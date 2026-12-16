# Pin the SCP base URL: it is where the SCP API token is sent, so an
# environment override (NETCUP_SCP_BASE_URL) must not redirect it. An explicit
# provider attribute wins over the env var in provider v2.1.1 (envOrString).
# The value is the upstream default. Cost: callers cannot use count, for_each,
# enabled or depends_on on this module (OpenTofu legacy-module rule).
provider "netcup" {
  scp_base_url = "https://www.servercontrolpanel.de/scp-core"
}

# Server id comes either directly from var.server_id, or from an exact-name
# lookup in the account server list. The exactly-one-of rule is enforced by
# a variable validation (see variables.tf); the account-level ambiguity
# (zero or several servers with the same name) is caught by the check block.
data "netcup_scp_servers" "all" {
  count = var.server_name != null ? 1 : 0
}

# Reverse DNS is not consumed by this module, and the SCP API's
# representation of it is not stable (2026-10-21: it started returning a list
# where the provider's generated schema declares a map, which fails the read
# with "State Conversion Error: expected map for type
# tftypes.Map[tftypes.String]" — issue #216). `load_rdns = false` asks the API
# not to send the field at all; an absent attribute converts to null and the
# read succeeds. Only `mac` / `ipv4addresses` / `ipv6addresses` are used
# (main.tf, outputs.tf).
data "netcup_scp_server_interfaces" "anchor" {
  count     = local.resolved_server_id != null ? 1 : 0
  server_id = local.resolved_server_id
  load_rdns = false
}

# Stateless re-adopt note (no `import` block lives here on purpose): import
# blocks are root-only, and this module is consumed as a CHILD module
# (registry use, examples/quickstart) — an embedded block fails every
# consumer's validate, even with an empty for_each (verified). The
# canonical conditional-import pattern (for_each, empty = zero) lives in
# examples/quickstart/main.tf targeting
# module.tang_anchor.netcup_scp_server.anchor[0]. The device-flow workflow
# runs this tree AS its root; its mode=apply generates the equivalent
# one-shot import file at runtime (import-apply-discard) when live testing
# lands — never a committed block here. The firewall policy is re-adopted
# too: the workflow discovers the ATTACHED steady-state policy by its exact
# deterministic name via the interface-firewall endpoint pre-apply and
# imports netcup_scp_user_firewall_policy.tang[0] with the provider's
# `<user_id>/<policy_id>` id — create path only when none is attached
# (issue #101: updates are in-place PUTs, no ForceNew, so runs converge on
# one policy instead of leaking one per apply).

# Adopt (do not create) the existing server and patch its mutable attributes.
# Servers cannot be created or deleted through the SCP API — the user orders
# the box manually; this resource adopts it and keeps its config in sync.
resource "netcup_scp_server" "anchor" {
  count = local.resolved_server_id != null ? 1 : 0

  server_id       = local.resolved_server_id
  hostname        = var.hostname
  os_optimization = "LINUX"
  # No autostart here by design: it is Optional+Computed, so an unset value
  # is never sent and the netcup default stays. Live 2026-09-08 (v1 PUT-all)
  # the API 400'd `server.autostart.alreadyactive`. Confirm once in
  # SCP → server → autostart.
}

# Account-level firewall policy: tang (TCP/80) is reachable only from the
# main box. Egress is explicitly ACCEPT-all: some SCP firewall implementations
# have a DROP_ALL egress implicit rule; we never want the anchor to be
# cut off from answering clevis challenges.
resource "netcup_scp_user_firewall_policy" "tang" {
  count = var.scp_user_id != null ? 1 : 0

  user_id     = var.scp_user_id
  name        = local.policy_name
  description = "Caddy origin (TCP/80+443): :80 main box + Cloudflare edge (orange/ACME); :443 CloudFront origin-facing ranges + main box only; egress open. Managed by terraform-piercloud-anchor."

  rules = concat(
    [
      {
        action            = "ACCEPT"
        direction         = "INGRESS"
        protocol          = "TCP"
        destination_ports = "80"
        sources           = ["${var.allow_main_box_ipv4}/32"]
      },
    ],
    var.allow_main_box_ipv6 != null ? [
      {
        action            = "ACCEPT"
        direction         = "INGRESS"
        protocol          = "TCP"
        destination_ports = "80"
        sources           = ["${var.allow_main_box_ipv6}/128"]
      },
    ] : [],
    local.extra_ingress_rules,
    # Caddy owns :80 (tang proxy + ACME HTTP-01 arrive via the orange
    # cloud; the main box still reaches :80 direct for clevis). :443 is the
    # CloudFront origin leg: only the published CLOUDFRONT_ORIGIN_FACING
    # ranges (local.cloudfront_origin_facing_cidrs) plus the main box are
    # admitted; Caddy admits them by raw peer address, and the CloudFront origin
    # client certificate is verified at the TLS layer (#202). The retired shared
    # origin header is not a gate. :8080/:8081 never leave loopback (on-box
    # bindings, not firewall rules).
    # rixlhq/netcup v2 models rule `sources` and `destinations` as unordered
    # sets, so the v1 order-sensitivity (issue #61) does not apply. One rule
    # per CIDR is kept so this upgrade does not churn live rules.
    # Equivalence: ACCEPT iff (port, proto, direction match AND the source
    # is in the edge set) — a union of singleton rules accepts exactly the
    # same packets as one rule carrying the whole set; the default posture
    # (deny otherwise) and every other rule are untouched.
    [
      for cidr in local.cf_edge_cidrs : {
        action            = "ACCEPT"
        direction         = "INGRESS"
        protocol          = "TCP"
        destination_ports = "80"
        sources           = [cidr]
      }
    ],
    [
      {
        action            = "ACCEPT"
        direction         = "INGRESS"
        protocol          = "TCP"
        destination_ports = "443"
        sources           = ["${var.allow_main_box_ipv4}/32"]
      },
    ],
    # No main-box IPv6 :443 rule: the Caddy gate exempts the v4
    # MAIN_BOX_IPV4/32 only (call D), so a v6 peer would be
    # firewall-admitted and Caddy-aborted — dead and misleading.
    # allow_main_box_ipv6 stays the :80 tang path (its documented scope).
    [
      for cidr in local.cloudfront_origin_facing_cidrs : {
        action            = "ACCEPT"
        direction         = "INGRESS"
        protocol          = "TCP"
        destination_ports = "443"
        sources           = [cidr]
      }
    ],
    # Egress: TCP and UDP both, and UDP is load-bearing. The clock is an
    # authenticated NTS client - NTS-KE runs on TCP/4460 but every NTP sample
    # is UDP/123 - so a TCP-only egress policy lets the handshake succeed and
    # leaves Reach 0 on every source forever (live 2026-12-16, run 49860705684:
    # four IPv4 NTS sources, handshake attempted, zero replies, the clock gate
    # refusing as designed). DNS is UDP too. "Egress open" was the stated
    # intent; this is the rule set that means it.
    [
      {
        action    = "ACCEPT"
        direction = "EGRESS"
        protocol  = "TCP"
      },
      {
        action    = "ACCEPT"
        direction = "EGRESS"
        protocol  = "UDP"
      },
    ],
  )
}

# Attach the policy to the anchor's first network interface.
resource "netcup_scp_server_interface_firewall" "anchor" {
  count = var.scp_user_id != null && local.resolved_server_id != null && local.interface_mac != null ? 1 : 0

  # attach (enabled firewall management only)

  server_id = local.resolved_server_id
  mac       = local.interface_mac
  active    = true

  user_policy_ids = [netcup_scp_user_firewall_policy.tang[0].id]

  # Live 2026-09-08: the server resource's hostname PUT is async (server
  # lock ~minutes); the parallel interface PUT 409'd with
  # `server.lock.error`. Serialize: wait for the server update to settle
  # before touching its interface.
  depends_on = [netcup_scp_server.anchor]
}

locals {
  # Policy key: the canonical hostname (operator-readable, public). The
  # server id deliberately left the name (issue #121): it is the alias →
  # netcup-account join key and policy names land in public logs/summaries.
  # 020's sweep-post (apply mode) retires, in the same run, an unattached
  # piercloud-anchor- policy ONLY when its name equals one of this server's
  # two exact names: piercloud-anchor-<hostname> (below) or the pre-change
  # piercloud-anchor-<hostname>-<server_id> (one-time migration, current
  # hostname only). Exact equality, never a suffix (issue #200): a policy
  # name is account-wide while the sweep's attachment check reads only this
  # server's interface, so a suffix-sharing name from a sibling server would
  # read as an orphan and be deleted. A pre-#121 policy minted under a FORMER
  # hostname is intentionally not matched and lingers (non-destructive) —
  # matching the id suffix alone is the class #200 removed. The attached live
  # policy is never touched (D3, issues #101/#121).
  policy_name = "piercloud-anchor-${var.hostname}"

  # Cloudflare edge ranges (public constants — same class as the Keycloak
  # discovery URL baked into the workflow; source: the IP Ranges page
  # linked from cloudflare.com). Refresh here when they change. They are the
  # Cloudflare half of the :80 firewall rule (main.tf below), i.e. the ACME
  # HTTP-01 path the zone-side cache-bypass ceremony routes through the edge
  # (docs/dr.md); tang's :80 path is main-box-only, and the dashboard is the
  # :443 leg, whose peers are the CloudFront ranges in cloudfront_ranges.tf.
  # The rendered Caddyfile carries no proxy-trust list (issue #225).
  cf_edge_cidrs = [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
  ]

  # T2 twin-anchor opt-in (both empty by default = single anchor t:1, and
  # the firewall above collapses to exactly the pre-M3 rule set).
  # extra_allowed_source_ips feeds additional INGRESS TCP/80 rules above
  # (one per entry; /32 for IPv4, /128 for IPv6).
  # extra_tang_urls feeds the SSS bind snippet via outputs (bind_name /
  # regen_hint): nothing needs to reach this anchor on the twin's behalf,
  # so twin URLs carry no firewall meaning here.
  twin_tang_urls   = var.extra_tang_urls
  anchor_bind_name = var.anchor_hostname

  extra_ingress_rules = [
    for ip in var.extra_allowed_source_ips : {
      action            = "ACCEPT"
      direction         = "INGRESS"
      protocol          = "TCP"
      destination_ports = "80"
      sources           = ["${ip}${strcontains(ip, ":") ? "/128" : "/32"}"]
    }
  ]

  # First interface of the adopted server; sorted for determinism.
  # try() guards the empty-interface-list case (an unguarded [0] crashes
  # plan with "Invalid index ... empty set"); the firewall resource's count
  # re-checks for a non-null MAC before consuming it.
  interface_mac = var.scp_user_id != null && local.resolved_server_id != null ? (
    try(sort([for i in data.netcup_scp_server_interfaces.anchor[0].scp_server_interfaces : i.mac])[0], null)
  ) : null
}

check "server_id_resolution" {
  assert {
    condition     = local.resolved_server_id != null
    error_message = "server_id could not be resolved: set var.server_id directly, or set var.server_name to the exact SCP name of the server to adopt (exactly one of the two)."
  }
}

check "server_name_unique" {
  assert {
    condition = var.server_name == null || length(local.server_id_by_name) == 1
    error_message = format(
      "Server name %q matched %d servers in your netcup account; it must match exactly one. Rename the server in the SCP or use var.server_id instead.",
      var.server_name != null ? var.server_name : "", length(local.server_id_by_name),
    )
  }
}
