# DNS configuration reference

`dns { ... }` configures DNS in dae syntax and covers named upstream servers, request and response routing, hosts, EDNS Client Subnet, cache, and the optional standalone listener.

## Example

```dae
dns {
    # Omit bind to keep the standalone listener disabled.
    # bind: 'tcp+udp://:1053'
    use_host: true
    ipversion_prefer: 4

    upstream {
        default: 'udp://223.5.5.5:53'
        cloudflare_dot: 'tls://1.1.1.1:853?tls_server_name=cloudflare-dns.com'
        google_doh: 'https://dns.google/dns-query' -> proxy
    }

    routing {
        request {
            sip(192.168.50.0/24, 100.64.0.0/10) -> google_doh
            qname(geosite: category-ads-all) -> reject
            qname(suffix: cn) -> default
            qtype(https) -> reject
            fallback: default
        }
        response {
            upstream(google_doh) -> accept
            ip(geoip: private) && !qname(geosite: cn) -> google_doh
            fallback: accept
        }
    }

    optimistic_cache: true
    optimistic_cache_ttl: 600
    max_cache_size: 10000
    fixed_domain_ttl {
        ddns.example.org: 10
        nocache.test: 0
    }
}
```


## Resolver pipelines

Tier 0 keeps the legacy `routing.request` and `routing.response` tables. Tier 1 keeps those tables and adds named resolvers that request rules and other resolvers can reference. Tier 2 replaces the tables with flat client `routing` rules; keep its `node_host` rules separate. Do not mix flat and legacy routing, legacy cache scalars and `cache {}`, or legacy request `subtag()` and `node_host`, even across includes.

```dae
dns {
    cache { size: 10000 }
    upstream {
        primary: 'udp://192.0.2.53:53' -> direct
        backup: 'tcp://192.0.2.54:53' -> direct
    }
    resolver {
        local {
            upstream: fallback(primary, backup, wait: 150ms)
            ttl: 60..300
        }
        local_v4: local -> prefer(ipv4)
    }
    node_host { qname(suffix: nodes.example) -> primary }
    routing {
        qtype(https, svcb) -> reject(nodata)
        ingress(bind) -> local_v4
        fallback: local
    }
}
```

Resolver and upstream names use one ASCII-lowercase namespace. A resolver name is an identifier of ASCII letters, digits, `_`, `-` and `.`; it cannot be `default`, an upstream name, another resolver, or a reserved keyword (`asis`, `hosts`, `reject`, `reply`, `accept`, `direct`, `fallback`, `parallel`, `forward`, `cache`, `prefer`, `project`, `ttl`, `ecs`, `drop_qtype`, `response`). A resolver name conflict reports `dns-name-conflict`.

Write a resolver as a block of `key: value` settings or as a stage chain, as `local` and `local_v4` do in the example above.

A continuation starts with a spaced `->` on the next line; comment-only lines are allowed, and a blank line breaks the chain. Block fields are `upstream`, `timeout`, `ecs`, `cache`, `project`, `prefer`, `ttl`, `drop_qtype`, `reject`, `reply` and `response`. `upstream` must name a resolver or upstream, `asis`, `hosts`, or a `fallback` or `parallel` of them. `forward(name[, timeout: <duration>])` names a target in a chain and can add its own timeout.

A chain needs exactly one target stage and accepts at most one stage of each other kind; duplicate stages are rejected. Resolver references must be acyclic. On each path, resolver references, combination branches and `response` tables share one depth limit of eight levels. Combinations hold two to four branches; a chain's branches together hold at most four concurrent leaves. `parallel` cannot contain another `parallel`.

### Stages

| Stage | Arguments | Effect |
| --- | --- | --- |
| Upstream or resolver name | identifier | Query that upstream, or evaluate the named resolver. |
| `forward(name[, timeout: <duration>])` | target name; optional positive duration | Select the target and apply the timeout to this stage. |
| `asis` | | Re-query the intercepted original destination. Fails without one. |
| `hosts` | | Answer IN A/AAAA from the `use_host` snapshot; a miss falls through to the next rule or branch, and yields no match when none remains. |
| `reject` or `reject(nodata\|nxdomain\|refused)` | optional RCODE | Return a local response with that RCODE; bare `reject` is `nodata`. |
| `reply(IP, ..., [ttl: <seconds>])` | one or more literal IPs; optional positive TTL, default `60` | Return a synthetic NOERROR answer with matching A/AAAA records; other QTYPEs get NODATA. `reply` publishes no routing facts by default; `project(on)` lets eligible non-loopback, non-unspecified literal addresses publish. |
| `fallback(branch, ... [, wait: <duration>] [, primary_timeout: <duration>] [, accept: <conditions>])` | two to four `->`-joined branch chains | Start branches in order. The next branch starts when an earlier branch fails or returns an unusable answer, or after `wait` when set. `Closed` or `BudgetExceeded` from any branch, or a first-branch refusal, overload, or terminal upstream error, ends the group. `primary_timeout` bounds the first branch. |
| `parallel(branch, ... [, wait: <duration>] [, primary_timeout: <duration>] [, accept: <conditions>])` | two to four `->`-joined branch chains | Start branches eligible for speculative execution together; an ineligible branch waits until it gains primary eligibility. `primary_timeout` bounds the first branch. `wait` is accepted but staggers branch starts only in `fallback`. |
| `accept` | | Response tables only: keep the current response. |
| `cache(off\|false)` | | Bypass cache reads and writes for this path. Place it in a standalone chain or on the whole combination, not inside a `fallback` or `parallel` branch. |
| `drop_qtype(type, ...)` | QTYPE names or numeric codes | Answer matching QTYPEs with NODATA before exchange, without caching or routing projection. |
| `ecs(strip\|auto\|auto(IPv4)\|IPv4\|IPv4/prefix)` | | Override ECS on this path: disable honk-injected ECS while forwarding the original query unchanged, infer, or set a prefix. The policy closest to the upstream takes precedence. |
| `prefer(ipv4\|ipv6\|off\|none)` | | Override address-family preference for rendering on this path. |
| `project(on\|true\|off\|false)` | | Enable or suppress routing projection for this path. |
| `ttl(<n> \| <min>..<max> \| min: <n>, max: <n>)` | positive `u32` bounds | Clamp the selected TTL of positive answers into the inclusive range. A single value sets both bounds. |
| `timeout(<duration>)` | positive duration | Bound exchanges on this path; the smallest bound applies. |
| `response { ... }` | response rule table | Evaluate the returned answer. Every `response` stage runs in written order on a new upstream answer. |

Durations accept `ms` or `s` suffixes, such as `150ms` or `2s`, or a bare number of milliseconds. A bare `accept` is rejected in request chains. `reject`, `reply` and `drop_qtype` do not read or write the cache. A `hosts` address entry does not read or write it; a `hosts` alias selects a new request plan for the target name. That plan can use the cache or query upstream, and the composed answer is not cached.

A `response` table uses the same rule syntax and response predicates listed below. `upstream(name)` matches the leaf upstream that produced the answer, not a resolver name. A response rule can query an upstream or resolver, accept, reject, or stop the table.

### Pipeline conditions

Conditions in one rule are joined with `&&`; predicate arguments are OR-ed; prefix a predicate with `!` to negate it.

| Syntax | Tables | Meaning |
| --- | --- | --- |
| `qname(...)` | Request, response, `node_host` | Match the query name using `suffix:`, `keyword:`, `full:`, `regex:`, `geosite:`, or a bare suffix. |
| `cname(...)` | Response | Match the answer's CNAME targets with the same matcher forms as `qname`. |
| `qtype(type, ...)` | Request, response, `node_host` | Match QTYPE names or numeric codes. |
| `qclass(in, ch, hs, any, ...)` | Request, response, `node_host` | Match QCLASS names or numeric codes. |
| `sip(IP, CIDR, ...)` | Request, `node_host` | Match the logical client source. |
| `ingress(transparent, bind, internal, api)` | Request, `node_host` | Match the query origin. |
| `subtag(tag, ...)` | `node_host` only | Match subscription tags: exact, `keyword:`, or `regex:`, case-sensitive. |
| `upstream(name, ...)` | Response | Match the leaf upstream that produced the answer; names are ASCII-lowercased. |
| `resp_ip(IP, CIDR, geoip: name, ...)` | Response | Match any answer IP against a CIDR or GeoIP set. |
| `rcode(noerror, formerr, servfail, nxdomain, notimp, refused, ...)` | Response | Match the response code by name or numeric value. |
| `has_resp` | Response | Match when a response wire exists. |
| `has_wanted_ans` | Response | Match when the response contains a record of the queried QTYPE. |

`sip` and `subtag` are false under negation when no source or subscription tag exists. `qname`, `qtype`, `qclass`, `sip` and `ingress` are the request-side predicates; `cname`, `upstream`, `resp_ip`, `rcode`, `has_resp` and `has_wanted_ans` are response-only. A `node_host` rule also sees the indexed host's subscription tags; `subtag` is rejected in client routing.

### Cache block

`cache {}` sets the flat cache policy and cannot be combined with legacy cache scalars or declared twice. Defaults: `size: 10000`, `ttl: 0`, `neg_ttl: 300`, `stale_ttl: 30`, `stale_retention: 3600`, `persist: true`. Changing the effective size requires restart.

| Field | Meaning |
| --- | --- |
| `size` | Maximum answer entries; must be positive and follows the shard and byte-budget rules of [`max_cache_size`](#max_cache_size). |
| `ttl` | Cache and reply TTL in seconds for positive NOERROR answers with records; `0` uses the minimum non-OPT wire TTL. A resolver `ttl` stage clamps the answer TTL instead; otherwise `fixed_domain_ttl` overrides this value. |
| `neg_ttl` | Cap for NXDOMAIN, SERVFAIL and NODATA lifetimes. |
| `stale_ttl` | TTL written into served-stale positive answers; `0` keeps cached wire TTLs. |
| `stale_retention` | Seconds an expired positive or NODATA answer stays eligible for serve-stale. |
| `persist` | Whether positive cache writes notify [`store_dns`](./experimental.md) persistence. |

Without a `cache {}` block, the legacy cache defaults apply, including the 600-second fixed TTL. `cache(off)` bypasses reuse; `project(off)` independently inhibits routing updates. Pure `prefer` or `project` wrappers share a cache entry; different resolution chains do not. Tier 2 `reject` and `drop_qtype` never cache or clear routing facts. A legacy response `reject` publishes a synthetic answer, but cache eligibility uses the original upstream response; for example, an upstream REFUSED rendered as an empty NOERROR stays uncached. `reply` defaults to no projection and never clears a family.

## Fields

| Key | Default | Meaning |
| --- | --- | --- |
| `bind` | `omitted` (`""`) | Optional standalone DNS listener; an empty value disables only this listener. See [`bind`](#standalone-listener-bind). |
| `use_host` | `omitted` (`false`) | Repeatable hosts source: `true` or the path `/etc/hosts` reads standard hosts syntax, and any other path reads an OxiDNS-compatible rule file. See [`use_host`](#hosts-snapshot-use_host). |
| `client_subnet` | `omitted` (`""`) | Optional EDNS Client Subnet preset for named upstreams: IPv4, IPv4 CIDR, `auto` or `auto(IPv4)`. See [`client_subnet`](#edns-client-subnet-client_subnet). |
| `upstream { ... }` | `omitted` (`default: 'udp://223.5.5.5:53'`) | Named upstream servers, equivalent to the Clash configuration's `nameserver`; the first explicit block replaces the built-in entry. See [Upstreams](#upstreams). |
| `routing { ... }` | `omitted` (no rules; request fallback `default`; response fallback `accept`) | Tier 0 ordered `request` and `response` tables, or Tier 2 flat client rules; the first matching rule wins. See [DNS routing](#dns-routing) and [Resolver pipelines](#resolver-pipelines). |
| `resolver { ... }` | `omitted` | Named resolver pipelines usable from request routing, Tier 2 rules, and other resolvers. See [Resolver pipelines](#resolver-pipelines). |
| `node_host { ... }` | `omitted` | Node-host rule table for subscription node hostnames. See [Node server hosts](#node-server-hosts). |
| `cache { ... }` | `omitted` | Flat cache policy; cannot be combined with legacy cache scalars. See [Cache block](#cache-block). |
| `ipversion_prefer` | `omitted` (`both`) | Address-family preference for lookups and upstream dialing; an unparsable value keeps `both` and is reported as a diagnostic. See [`ipversion_prefer`](#ipversion_prefer). |
| `optimistic_cache` | `omitted` (`true`) | Enables positive and negative cache reads and writes. See [`optimistic_cache`](#optimistic_cache). |
| `optimistic_cache_ttl` | `omitted` (`600` seconds) | Fixed cache and wire TTL for cacheable positive NOERROR answers with records; `0` uses the upstream's minimum TTL. NXDOMAIN, SERVFAIL, NODATA and other response codes do not use it. See [`optimistic_cache_ttl`](#optimistic_cache_ttl). |
| `optimistic_stale_reply_ttl` | `omitted` (`30` seconds) | TTL for served-stale positive answers; a non-zero value replaces every non-OPT RR TTL and `0` keeps cached policy-rewritten wire TTLs. See [`optimistic_stale_reply_ttl`](#optimistic_stale_reply_ttl). |
| `max_cache_size` | `omitted` (`10000`) | Maximum number of cache entries, at most 100,000; it also sets the per-shard byte budget. See [`max_cache_size`](#max_cache_size). |
| `fixed_domain_ttl { domain: seconds }` | `omitted` (empty) | Per-domain positive and NODATA TTL overrides; `0` disables caching for every response code except a positive answer with a resolver `ttl` stage. See [`fixed_domain_ttl`](#fixed_domain_ttl). |

All keys are optional. `omitted` in the Default column marks a key you may leave out; the parenthesized text is its default value or equivalent spelling. See [Parsing rules](#parsing-rules) for scalar extent, comments and accepted boolean spellings.

A SIGHUP reload rejects a change to the `bind` host, port or transport set as restart-required; see [`bind`](#standalone-listener-bind).

## Standalone listener (`bind`)

The standalone listener uses ordinary host-netns sockets. TUN and XDP with Host egress require the effective `global.so_mark_from_dae` before bind/listen (including readback); accepted TCP inherits it. Both prepare enabled bind addresses before capture. Standalone TUN DNS learns in its plain scope, even on loopback. With XDP Host, loopback clients use the active shared Host fact scope and other clients use a separate standalone scope. With no active Host egress, loopback DNS still serves without publishing Host facts. Persistent TCP rechecks admission per frame. Other XDP configurations, TC and ordinary embeddings keep their existing unmarked standalone path.

| Value | Result |
| --- | --- |
| `omitted` or `""` | No standalone listener. |
| Numeric `IP:port`, such as `127.0.0.1:1053` or `[::1]:1053` | UDP listener. |
| `udp://host:port` | UDP listener. |
| `tcp://host:port` | TCP listener. |
| `tcp+udp://host:port` | TCP and UDP listeners on the same address and port. |

A hostname requires a scheme, for example `udp://localhost:1053`. IPv6 literals use brackets. An empty host, as in `tcp+udp://:1053`, selects a wildcard address. Every form requires an explicit decimal `u16` port. Port `0` requests an ephemeral port; honk logs the selected address.

A bare hostname is invalid. The parser also rejects userinfo, paths, queries, fragments, backslashes, IPv6 zone identifiers, malformed brackets, unsupported schemes, and out-of-range ports. For a hostname, honk tries addresses in system resolution order and uses the first address on which every requested transport binds. Binding is synchronous and all-or-nothing. Any failure closes the other selected sockets and fails startup.

Listener ownership is process-scoped. A SIGHUP reload accepts a semantically equivalent spelling but rejects any change to the host, port or transport set as restart-required. A wildcard or LAN-facing bind exposes an unauthenticated recursive resolver. Restrict source access with the host firewall and never publish it to an untrusted network.

On TC, listening on `:53` does not preempt LAN traffic policy: non-`must` LAN TCP/UDP53 queries use transparent honk DNS even when dnsmasq or `dns.bind` owns the socket. Host-loopback and explicit native `direct(must)` delivery can still reach that ordinary listener; see the [listener matrix](../design/dns.md#dns-ownership-state-machine). TUN's standard local RPDB rule handles local destinations before capture; captured Direct uses Endpoint relay, not TC native delivery.

```dae
dns {
    bind: 'tcp+udp://127.0.0.1:1053'
}
```

## Hosts snapshot (`use_host`)

`use_host` is repeatable. `true`, `yes`, `1` or `on` in any case adds `/etc/hosts`. `false`, `no`, `0`, `off` or an empty value adds nothing and does not remove earlier sources. Any other value is a path. `/etc/hosts`, whether added by `true` or written as a path, uses standard `IP canonical-name aliases...` syntax. Every other path is an OxiDNS-compatible `matcher target...` rule file. All sources are read once in declaration order and merged into one snapshot. A later source replaces an earlier definition of the same exact name or matcher. Duplicate source paths are loaded once.

```dae
dns {
    use_host: true
    use_host: false # Does not remove /etc/hosts added above.
    use_host: 'hosts.txt'
}
```

An absolute path is used as written. Relative paths prefer an existing copy below `global.data_dir`, then an existing `/var/share/honk` copy, then an existing working-directory path. A missing path still resolves below `global.data_dir`. The query path uses the resulting immutable snapshot and performs no file I/O.

Custom matchers are `full:example.com`, `domain:example.com`, `keyword:text`, and `regexp:pattern`. An unprefixed name is an exact match, like `full:`. `domain:` matches the name and all label-boundary subdomains. Matching precedence is exact, longest domain suffix, first matching regexp, then first matching keyword. Redefining the same matcher replaces its target. Full, domain, and keyword names are ASCII case-insensitive and normalize trailing dots. Regexps remain case-sensitive and run against the lowercase name without a trailing dot. Use `(?i)` when a regexp needs case-insensitive matching. Duplicate addresses are removed.

A rule file has one matcher followed by one or more IPv4/IPv6 addresses or exactly one alias hostname per line. `#` always starts a comment, and there is no quoting, so a matcher cannot contain whitespace or `#`. An example `hosts.txt`:

```text
full:api.example.com 192.0.2.10 2001:db8::10
domain:example.org 192.0.2.20
keyword:internal 192.0.2.30
regexp:^(foo|bar)\.example$ 192.0.2.40 # Shared address
```

After hard `ipv4only`/`ipv6only` filtering, a known IN-class A or AAAA name takes precedence over request rules (including `reject`), cache lookup, and upstream exchange when no request plan uses a `hosts` stage. A `hosts` stage instead consults the snapshot at its position in the plan. If an address entry has no address in the requested family, honk returns NOERROR/NODATA without querying an upstream. Other classes and qtypes continue through the normal pipeline. Local address records use a 60-second TTL; a directly selected address rule clamps it with the plan `ttl` stage, while a `hosts` address branch inside `fallback` or `parallel` keeps 60 seconds. Hosts address answers bypass honk's DNS cache.

As a honk extension to the OxiDNS format, a rule may name exactly one domain instead of addresses. The name then becomes an alias of that domain:

```text
full:a.example b.example
domain:corp.example gateway.example
```

The target is normalized like a matcher name and must be a valid hostname. A rule that mixes names with addresses, names two domains, or aliases an exact name to itself is invalid. An A or AAAA query for an alias resolves the target with the same type through the whole pipeline: hosts, request rules, cache, upstream. The answer contains `CNAME` records from the queried name through any further aliases to the target. It then appends the target's CNAME and requested address records. Local alias CNAMEs and local address records use a 60-second TTL. Records from the target's answer retain the target's own TTL policy. The composed answer is uncached. The target lookup keeps the caller's cache policy, including an explicit cache bypass.

The derived target query requires exactly one question (`QD=1`), empty answer and authority sections (`AN=NS=0`), and either no additional records or exactly one OPT (`AR=0` or `1`). It replaces QNAME while preserving the transaction ID, all header flags, QTYPE and QCLASS. When present, the OPT keeps its exact class, TTL and option bytes, with its root owner encoded independently of the original question. Any other section shape fails before target I/O. honk does not strip records or fall back to querying the original name.

A target NODATA answers NOERROR with the CNAME chain only, and a target NXDOMAIN answers NXDOMAIN with the CNAME chain, as RFC 6604 specifies. Other full 12-bit response codes are returned without answer records. EDNS clients receive the full code, while a code that cannot be represented without EDNS becomes SERVFAIL without records. A failed target lookup fails the query. The composed answer preserves the final target response's `TC` bit, even when the composed packet fits within the client's size limit.

After all sources are merged, every alias target must reach a name that is not an alias within eight aliases. A loop or a longer chain is invalid, and the error names the matcher and target. Aliases also apply to hostnames honk resolves through its [node host hook](#node-server-hosts).

SIGHUP builds a new snapshot. Any unreadable source or invalid custom rule aborts startup. On reload the replacement generation fails before publication and the active generation remains in use.

## EDNS Client Subnet (`client_subnet`)

ECS reveals an approximate client network to upstream authoritative servers. Leave `client_subnet` empty unless CDN locality requires it. The setting applies only to named upstreams.

- Explicit value: an IPv4 address is a `/32`; honk normalizes an IPv4 CIDR to its network, so `203.0.113.7/24` sends `203.0.113.0/24`. IPv6, hostnames and ports fail the configuration.
- Automatic value: `auto` in any case sends bypass-marked UDP probes toward `1.1.1.1`, to destination ports `33434` through `33469`; `auto(IPv4)` changes only the target address. honk uses the route-selected local address when it is public. Otherwise, it checks at most 12 TTLs with three independent UDP flows per TTL and selects the first public ICMP hop. The result is always a `/24`. Inference gives up after two seconds. The probe needs neither DNS nor an HTTP service.
- Refresh: startup, SIGHUP and route/link/address changes resolve a new immutable value for the replacement DNS generation. A bounded failure disables generated ECS for that generation.

To probe toward another target:

```dae
dns {
    client_subnet: auto(9.9.9.9)
}
```

honk never overrides client-supplied ECS, including `/0`. A client query carrying any EDNS option, ECS included, is neither cached nor coalesced. ECS that honk adds does not affect caching. For generated ECS:

- The resolved dial route applies after both explicit `-> tag` selection and ordinary traffic routing. Direct attempts, including `-> direct`, are eligible; attempts with a proxy leaf omit ECS.
- honk judges each UDP address retry separately. ECS from a failed direct attempt cannot reach a proxied retry.
- For an eligible named-upstream query without ECS, honk adds the configured option after cache/singleflight admission. It validates any echoed ECS and removes only its injected state before caching or replying.
- The effective prefix partitions DNS policy identity, so answers cannot cross a changed automatic prefix. `asis` requests remain byte-for-byte unchanged.

## Upstreams

Each line has the form `name: 'uri'`, optionally followed by `-> node-or-group`:

```dae
upstream {
    default: 'udp://223.5.5.5:53'
    google_doh: 'https://dns.google/dns-query' -> proxy
}
```

Upstream and resolver names are ASCII-lowercased before lookup. The request and response action parsers trim and lowercase the token before they recognize a keyword or produce a target. Structured legacy targets and declarations are also ASCII-lowercased. Write lowercase names such as `alidns`. In dae syntax, two upstream declarations that differ only by case conflict.

Whole-config validation checks every effective named request and response rule or fallback against the declarations. It runs at startup and on reload. Parse-only loading APIs accept unresolved names for callers that do not validate the whole configuration. The first explicit `upstream` block replaces the built-in `default`: retain a declaration named `default`, select a declared fallback, or use a terminal request fallback such as `reject` or `asis`. A catch-all request rule does not waive fallback validation.

Later `upstream` blocks append to the first. Without resolver pipelines, a repeated name uses the last declaration. With `resolver`, `node_host`, flat `routing` or `cache {}`, duplicate upstream or resolver names are `dns-name-conflict` errors.

### URI schemes and defaults

| URI form | Runtime protocol | Default port / path |
| --- | --- | --- |
| `host[:port]` or `udp://host[:port]` | UDP, with TCP retry when the response has `TC` set | `53` |
| `tcp://host[:port]` | TCP DNS | `53` |
| `tcp+udp://host[:port]` or `udp+tcp://host[:port]` | Same as UDP | `53` |
| `tls://host[:port]` | DNS over TLS (DoT) | `853` |
| `https://host[:port][/path]` | DNS over HTTPS (DoH, HTTP/2) | `443`, path `/dns-query` |
| `h3://host[:port][/path]` or `http3://host[:port][/path]` | DNS over HTTP/3 (DoH3) | `443`, path `/dns-query` |
| `quic://host[:port]` | DNS over QUIC (DoQ) | `853` |

Schemes are lowercase only. honk does not reject an unknown or uppercase scheme; it treats the whole string as a UDP address. Check the spelling.

An IPv6 literal with a port needs brackets, as in `[2606:4700:4700::1111]:53`; a bare IPv6 literal uses the default port.

```dae
upstream {
    default: 'udp://[2606:4700:4700::1111]:53'
    cloudflare_v6_dot: 'tls://[2606:4700:4700::1111]:853?tls_server_name=cloudflare-dns.com'
}
```

For TLS-based protocols, the parser derives `tls_server_name` from a hostname. An IP-literal endpoint needs an explicit query parameter when certificate validation requires a DNS name:

```dae
cloudflare_dot: 'tls://1.1.1.1:853?tls_server_name=cloudflare-dns.com'
```

The parameter is removed from the dial address and overrides a hostname-derived value. The key is case-sensitive, its value is not percent-decoded, and the last non-empty occurrence wins. Other query pairs stay in the address. After a DoH or DoH3 path they become part of the request URI.

DoH and DoH3 send `POST` requests with `application/dns-message`. The HTTP authority is the endpoint's host and port. `tls_server_name` changes only SNI and certificate validation, so an IP-literal DoH server must accept the IP as authority.

### Outbound selection

A trailing `-> tag` forces the upstream through that node or group. `-> direct` dials directly without consulting traffic routing, and `-> block` fails every query. When the tag matches no node or group, or the group has no available node, the query fails. It does not fall back to direct. Without a suffix, honk resolves the upstream destination and applies the ordinary traffic `routing { ... }` rules. That route can still select a proxy leaf. The legacy same-line form `name: 'uri' outbound: tag` remains accepted.

```dae
upstream {
    default: 'udp://223.5.5.5:53' -> direct
}
```

Traffic routing sees the upstream as a honk-originated flow. The flow carries the upstream hostname when there is one, the resolved IP and port, source `0.0.0.0:0`, and `l4proto` `udp` for UDP, DoQ and DoH3 or `tcp` for TCP, DoT and DoH. A UDP upstream is routed as `udp` even when the selected proxy carries it as TCP-DNS.

Only unquoted `->` and `outbound:` suffixes select detours. Inside a quoted URI they remain data; a changed legacy split emits `legacy-upstream-separator`. An unquoted token-head `#` starts a trailing comment, with `legacy-upstream-comment` for the changed interpretation. Put comments and outbound suffixes outside URI quotes.

| Protocol | Through a selected node/group |
| --- | --- |
| UDP (`udp`, bare, `tcp+udp`, `udp+tcp`) | Carried as TCP-DNS through the outbound. |
| TCP | Supported through the outbound TCP stream. |
| DoT | Supported; TLS runs over the outbound TCP stream. |
| DoH | Supported; TLS and HTTP/2 run over the outbound TCP stream. |
| DoQ | Supported through the outbound's UDP-capable `PacketTransport`. |
| DoH3 | Supported through the outbound's UDP-capable `PacketTransport`. |

A group with an [`exit`](./groups.md#exit) carries TCP, DoT, DoH and proxied UDP upstreams over the route's TCP stream. DoQ and DoH3 filter out synthesized multi-hop routes before group selection. An eligible UDP-capable node, including a configured chain with UDP support or a route that collapses to one eligible node, can serve them. A selected `block` remains terminal.

## DNS routing

`routing.request` and `routing.response` hold the legacy Tier 0/1 tables. Tier 2 replaces them with flat rules directly under `routing`; see [Resolver pipelines](#resolver-pipelines) for its predicates and stages. The first matching rule wins. Arguments inside one condition are OR-ed; conditions joined with `&&` are AND-ed. Prefix a condition with `!` to negate it.

Use `qtype(aaaa) -> reject` in `dns.routing.request` for a routing rule. Separately, an embedder can set `TunnelConfig.disable_ipv6` to `true` for a tunnel: its clients receive uncached NOERROR/NODATA for AAAA, including hosts entries. Pass `false` for normal dual-stack DNS. This does not close IPv6 sockets, change literal IPv6 connections or filter SVCB (64) or HTTPS (65). Node-host lookups and native API diagnostics retain their configured DNS policy.

In request and response rules, single or double quotes protect `,`, `)`, `&&`, `->`, `#`, and `//` inside matcher arguments. Only an unquoted token-head `#` starts a comment, after a space or tab; glued hashes remain data. `//` is not a comment. Trailing slash-comment text omits the malformed rule with `legacy-slash-comment`. Replace it with `#`. A quoted QTYPE list such as `qtype('a,aaaa')` still selects both types with `legacy-quoted-list`. Prefer bare or individually quoted items.

Unknown or malformed conditions and unsupported predicates omit the whole rule with a located warning, never just one conjunct. Unknown QTYPE names produce `invalid-qtype`, including mixed and negated lists. Correct the name or use its numeric code. Explicit `qtype()` remains match-nothing. An invalid `qname` or `subtag` regexp and an empty `sip()` pass parsing but fail startup or reload.

Put each complete call and action on one physical line. Incomplete nonblank lines are omitted with located `incomplete-dns-rule`. DNS never joins them. Text after a complete matcher produces `trailing-matcher-text` and omits the whole rule. Leading and argument-position quotes must close on the same line. An unterminated quote produces one lexical diagnostic and omits the line only if every open block has a surviving closer. Otherwise the document fails. Required closers hidden by the malformed quote cannot close blocks.

### Conditions

| Syntax | Scope | Meaning |
| --- | --- | --- |
| `qname(suffix: example.com)` | Request and response | Dot-boundary suffix; a bare argument also means suffix. |
| `qname(keyword: ads)` | Request and response | Substring match. |
| `qname(full: api.example.com)` | Request and response | Exact domain match. |
| `qname(regex: ...)` | Request and response | Rust regular expression match; quote it when it contains parentheses. |
| `qname(geosite: cn)` | Request and response | Match domains expanded from the named geosite category; `category@attr` keeps only entries carrying that attribute. |
| `qtype(a, aaaa, ...)` | Request and response | Match QTYPE names or a numeric `u16`. Recognized names are `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `PTR`, `SOA`, `SRV`, `HTTPS`, `SVCB`, `ANY`, and `*`. `*` is an alias for `ANY`, not a wildcard. |
| `sip(192.168.50.1, 100.64.0.0/10, 2001:db8::/32)` | Request only | Match the logical client source against any listed IP host or CIDR. |
| `subtag(MyAirport, keyword: Air, regex: ^Paid)` | Request only | Match the subscription tags of a [node server host](#node-server-hosts) lookup: exact, `keyword:` or `regex:`, case-sensitive. |
| `upstream(name, ...)` | Response only | Match the leaf upstream that produced the current response. Names are ASCII-lowercased like declarations. |
| `ip(192.0.2.0/24, geoip: private, ...)` | Response only | Match when any answer IP belongs to a listed CIDR or GeoIP set. |

`qname` matches the lowercase query name without a trailing dot. `full:` and `suffix:` patterns are lowercased, but a trailing dot in a pattern is kept and never matches. `keyword:` and `regex:` patterns are case-sensitive; write them in lowercase or add `(?i)`.

The first unquoted `)` ends a condition, so quote a regexp that contains parentheses:

```dae
dns {
    routing {
        request {
            qname('regex: ^(foo|bar)\.example$') -> default
            qname(geosite: geolocation-!cn@cn) -> default
            qtype(*) -> reject
            qtype(a, aaaa) -> default
        }
    }
}
```

When `geosite.dat` or `geoip.dat` is unavailable, its expansion matches nothing. An unknown category, code or attribute warns and matches nothing, so negating it alone makes the condition always true. `geoip: private` is built in and needs no asset file; see [asset locations](./global.md#data-directory-and-asset-paths).

A fully quoted `subtag` argument is an exact tag: `subtag('keyword: Air')` matches the tag `keyword: Air`, while `subtag(keyword: Air)` matches any tag containing `Air`.

For transparent port-53 and `dns.bind` ingress, the logical source is the socket peer. DNS resolution for an admitted TCP/UDP flow uses that flow's client address. Internal, bootstrap, prefetch, and Clash API queries have no logical source. An unknown source makes both positive and negated `sip` conditions false, so request routing continues to the next rule or fallback. `sip` is not valid in response routing.

DNS `sip()` and `ip()` share one IP-or-CIDR decoder. Bare IPv4 and IPv6 addresses mean `/32` and `/128`. CIDR host bits are truncated with `dns-network-host-bits`. Malformed networks produce located `invalid-dns-network` diagnostics and omit the whole dae rule. Constructed invalid routing fails router/policy construction. Equivalent network spellings use the same policy identity without reordering or deduplicating arguments.

### Node server hosts

In Tier 0/1, a request rule containing `subtag(...)` can claim matching subscription node hostnames, including XHTTP download hosts:

```dae
dns {
    upstream {
        alidns: 'udp://223.5.5.5:53'
        providerdoh: 'https://doh.provider.example/dns-query' -> direct
    }
    routing {
        request {
            subtag(MyAirport) && qname(suffix: private.provider.example) -> providerdoh
            fallback: alidns
        }
    }
}
```

- A chain has no server hostname of its own. Its physical hops keep their own subscription tags.
- Legacy request fallback does not claim a node. In `node_host`, an explicit fallback claims only indexed physical node hosts; omitting it leaves unmatched names to bootstrap. Static nodes have no subscription: neither `subtag` nor its negation matches.
- A claimed lookup queries only the selected upstream, honors `strategy` and `use_host`, and skips the cache and response rules. It never falls back, so its failure fails the physical node or probe connection.
- A claim applies to the hostname. It is not an end-to-end policy for the download destination. A download's preliminary URL lookup for routing is best effort; proxied URL domains are still resolved by the proxy, while that proxy's own node-server lookup obeys the rule. Downloads using an explicit bootstrap resolver bypass the hook.
- Tags attach to the hostname, not the node. Nodes from different subscriptions that share a hostname share the union of their tags, so the first matching rule picks one upstream for that hostname.
- A legacy `subtag` rule permits only `qname` companions. All reachable leaf declarations of a `node_host` target must explicitly use `-> direct`. ECS, deadlines, parallel and fallback are allowed; cache, view, hosts, reply and response stages are not.
- The upstream's own hostname, ECH discovery and the offline `delay` subcommand still use the bootstrap resolver.
- A host matching a `use_host` [alias](#hosts-snapshot-use_host) resolves to its target instead. If the alias chain ends at an address entry, it resolves to those addresses. Otherwise it resolves as a node host with that name would: through a `subtag()` rule claiming the target, or else bootstrap. A direct address entry matching the original hostname does not claim it through this hook. An address entry at the end of an alias chain is used. Every claimed lookup, including a local address result or a bootstrap target, obeys DNS runtime admission and cancellation. Once the target/subtag path is selected, its failure is authoritative. A reload that removes the alias before the lookup runs resolves the original host as if it had no alias.
- Aliases are matched against every hostname that reaches the bootstrap resolver, not only node server hosts. That includes the URL host of a subscription, geodata or external UI download that names no explicit bootstrap resolver. It also includes a SOCKS5 node's UDP relay host, and the bootstrap fallback of health checks, latency tests, connectivity probes and internal name resolution. DNS upstream hostnames and ECH discovery do not reach the hook.
- Recorded flows show the pinned node-host decision, including indexed misses, aliases and authoritative errors. `bootstrap::query_ech_config` uses the global bootstrap resolver directly, not this table.

### Request actions

These actions belong to Tier 0/1 request tables. Tier 2 target stages are listed under [Stages](#stages).

| Action | Result |
| --- | --- |
| `reject` | Return an empty successful response. |
| `asis` | Create a new query to the intercepted original DNS destination using honk-originated sockets, not the client's network source IP/port. A transparent query preserves its ingress transport; UDP retries the same destination over TCP when the response has `TC` set. A standalone query has no original destination and fails instead of recursing into the listener. |
| Upstream name | Query that named upstream. |
| `fallback: reject\|asis\|<upstream>` | Action used when no request rule matches; default is upstream `default`. |

Both routing blocks accept `default:` as a legacy alias for `fallback:`.

A source-aware lookup carries no intercepted DNS-server destination. Ordinary lookups that need `asis` fail closed. Only sniffed-domain verification may retry the particular A or AAAA query that lacked a destination, through the configured request `fallback` if it can reach a named upstream for that type. The retry bypasses the shared cache and does not publish routing facts. It does not use bootstrap DNS or pick the first upstream.

Verification never sends that extra query for private, loopback, link-local, unspecified, multicast, limited broadcast or shared (`100.64.0.0/10`) destinations, including IPv4-mapped addresses. An exact same-family answer is `matched`; a missing original destination with no permitted retry is `unavailable`. After any retry, an answer for the other family alone is `failed`, not grounds for trusting the sniffed name.

Native `direct(must)` bypass differs from `asis` re-querying; see [DNS source/NAT and projection caveats](../design/dns.md#ingress-paths).

### Response actions

These actions belong to Tier 0/1 response tables. Tier 2 response tables use the same predicates and target stages listed under [Resolver pipelines](#resolver-pipelines).

| Action | Result |
| --- | --- |
| `accept` | Return the current response. |
| `reject` | Replace the current response with an empty successful response. |
| Upstream name | Re-query through the named upstream, then evaluate response routing again. |
| `fallback: accept\|reject\|<upstream>` | Verdict or named upstream used when no response rule matches; default is `accept`. |

NXDOMAIN and SERVFAIL skip response rules and fallback. When the upstream exchange fails or returns SERVFAIL for a cacheable query, honk serves a retained [expired answer](#cache-and-fixed-ttl) instead if one exists. A local packet refusal never does.

A response traversal allows at most three upstreams, including the initial upstream. The planner rejects a fourth exchange and any re-query cycle.

## Address-family strategy

### ipversion_prefer

`ipversion_prefer` sets the address-family preference for eligible A and AAAA lookups.

| dae setting | Internal strategy | Behavior |
| --- | --- | --- |
| omitted | `both` | Run eligible A and AAAA work concurrently; suppress neither family. |
| `ipversion_prefer: 0` | `both` | dae's no-preference value; the same behavior as omitted. |
| `ipversion_prefer: 4` | `preferipv4` | Prefer IPv4 while retaining IPv6 fallback. |
| `ipversion_prefer: 6` | `preferipv6` | Prefer IPv6 while retaining IPv4 fallback. |

`ipversion_prefer` defaults to `both`. A value honk cannot parse keeps `both` and is reported as a diagnostic. The internal `ipv4only` and `ipv6only` modes are not expressible with dae `ipversion_prefer` syntax.

```dae
dns {
    ipversion_prefer: 4
}
```

### Preferred-family lookups

In a preference mode, both families remain queryable. For a non-preferred A/AAAA request, honk issues the preferred-family sibling query through the same pipeline. It preserves the caller's logical source, original destination, ingress profile, and wire profile except QTYPE. If the preferred family has an address, the non-preferred answer is suppressed as NODATA. If it has none, or the sibling has an ordinary availability failure, the non-preferred answer is returned. A typed local packet refusal, including carrier Capacity, instead terminates resolution with that cause and cannot be replaced by a stale answer. This adds one upstream query on a relevant cache miss.

### Bootstrap dial order

Put only an IPv6 literal inside brackets, for example `[2001:db8::1]:853`. Named upstreams in one pool reuse positive addresses for 5–300 s. Bootstrap sends and retries count toward the same 12-attempt execution limit as the DNS exchange; one resolver round reserves two socket credits even in a single-family mode.

The same strategy orders bootstrap-resolved addresses for an upstream hostname. `both` and `preferipv4` dial IPv4 first; `preferipv6` dials IPv6 first. TCP, DoT, DoH, DoQ, DoH3, and proxied DNS try subsequent addresses after a failed dial. Direct UDP uses its one retry for the other family before another address in the same family, then reuses the successful socket. The compatibility-only `ipv4only` and `ipv6only` strategies filter upstream dial candidates to that family.

## Cache and fixed TTL

### optimistic_cache

Enables positive and negative cache reads and writes. Defaults to `true`; with `false`, no cache reads or writes occur and replies keep upstream TTLs unless a pipeline `ttl` stage sets bounds.

```dae
dns {
    optimistic_cache: false
}
```

### optimistic_cache_ttl

Sets the cache lifetime and the returned RR TTLs for cacheable positive NOERROR answers with records. NXDOMAIN, SERVFAIL and NODATA follow [Negative answers](#negative-answers); other response codes are not cached. Defaults to `600` seconds. `0` uses the upstream's minimum TTL. The value is decimal seconds only: `10m` emits a diagnostic and selects `60`, not `600`.

```dae
dns {
    optimistic_cache_ttl: 600
}
```

### optimistic_stale_reply_ttl

Sets the TTL of served-stale positive answers. Defaults to `30` seconds. A non-zero value replaces every non-OPT RR TTL. `0` preserves cached policy-rewritten wire TTLs rather than authoritative TTLs. In that case, the outcome TTL derives from `extract_min_ttl` of that wire, falling back to 60 seconds when no positive TTL exists. For a non-zero value, the outcome TTL is the configured value even when no positive TTL exists. An invalid value emits a diagnostic and selects `30`.

```dae
dns {
    optimistic_stale_reply_ttl: 30
}
```

### max_cache_size

Sets the maximum number of cache entries and the per-shard answer-byte budget. Defaults to `10000`. The entry limit is divided across at most 16 shards, and each shard's budget is `max(entry capacity × 1 KiB, 65,535 bytes)`. honk evicts LRU entries until both limits hold. Individual answers over 65,535 bytes are not cached. Values above 100,000 clamp to 100,000 and `0` clamps to one entry, each with a warning. An invalid value emits a diagnostic and selects `10000`.

```dae
dns {
    max_cache_size: 20000
}
```

### fixed_domain_ttl

Overrides the positive and NODATA TTL for one domain, applied before `optimistic_cache_ttl`. Empty by default. `0` disables caching for every response code, including NXDOMAIN and SERVFAIL, unless a resolver `ttl` stage clamps a positive answer. Keys match one exact name, written in lowercase without a trailing dot, and they do not cover subdomains.

For example, `www.example.com` needs its own entry:

```dae
dns {
    fixed_domain_ttl {
        example.com: 120
        www.example.com: 120
        ddns.example.org: 10
        nocache.test: 0
    }
}
```

Each fixed TTL requires exactly one unsigned 32-bit decimal scalar. Bare and quoted values are accepted, including `0` and `4294967295`. Newly accepted quoted decimals emit `legacy-ttl-quoting`. Invalid or overflowing values emit `invalid-ttl`, and extra tokens emit `trailing-value`; either omits the entry. Put explanations after ` # `, not directly after the number.

### Cache entries and expiry

Request routing runs before cache lookup. Clients share a cache entry only when their queries are identical apart from the transaction ID. The queries must also arrive through the same ingress profile and select the same resolved plan and DNS policy (plus the `asis` destination when used). The raw client source is not part of the key. Preferred-family rendering still retains source metadata, so source-dependent sibling policy cannot leak through foreground singleflight.

With `optimistic_cache_ttl: 0` and no `fixed_domain_ttl` override, a positive NOERROR answer uses the minimum TTL across all non-OPT answer, authority, and additional records. A cached answer has every non-OPT record TTL rewritten to that minimum. If any such TTL is zero, honk does not cache the response and supersedes the exact cache slot. That prevents either an old address or an older negative from returning. A nonzero configured or fixed TTL still overrides that zero.

honk rewrites reply TTLs when it retains a cacheable positive answer or a resolver `ttl` stage clamps a positive answer. An uncacheable query, or `optimistic_cache: false` without a `ttl` stage, keeps upstream TTLs. Response codes other than NOERROR, SERVFAIL and NXDOMAIN, such as REFUSED, are not cached.

For legacy response routing: Cache lifetime selection uses the original upstream answer's class, response code, and TTL even when response-policy `reject` replaces the reply with synthetic NOERROR. A rejected positive NOERROR uses its original TTLs when no configured or fixed override applies; a rejected failure code is not cached.

Cache hits do not count down wire record TTLs. Supersession affects memory only. It does not delete a saved persistence row.

### Negative answers

NXDOMAIN is cached for `min(SOA TTL, SOA MINIMUM, neg_ttl)` seconds, with `neg_ttl` defaulting to `300`. Missing SOA or a zero SOA lifetime prevents caching and removes the existing positive and negative values for the exact cache key, so an old address cannot return as stale. A foreground result replaces whichever publication is present. A refresh removes only the revision it started from. `fixed_domain_ttl: 0` prevents caching without removing an existing entry. SERVFAIL otherwise retains its SOA-derived lifetime, defaulting to 60 seconds and clamped to `1..=neg_ttl`.

NODATA here means NOERROR with no answer records (`ANCOUNT=0`). A nonempty answer, including a CNAME/DNAME-only answer, remains positive. NODATA retains its full wire response in the positive slot for `min(SOA TTL, SOA MINIMUM, neg_ttl)` seconds. A nonzero `fixed_domain_ttl` takes precedence over both SOA and the cap, including when SOA is absent. Without that override, missing SOA or zero lifetime supersedes the exact slot without caching, just as for NXDOMAIN.

For legacy response routing: Cached NODATA remains eligible for serve-stale. The stale rewrite changes the SOA record TTL, not SOA MINIMUM. A response-policy `reject` applied to upstream NODATA produces an empty NOERROR wire. Its cache lifetime follows the same TTL rules using the rejected answer's SOA, not the synthetic wire. Subsequent requests reuse the synthetic response for that lifetime.

### Serve-stale and refresh

Expired answers, including cached NODATA, stay available for serve-stale for `stale_retention` seconds (default `3600`) unless evicted. `optimistic_stale_reply_ttl` or `stale_ttl` sets the reply TTL, not this window. A cache hit with at most `max(original TTL / 10, 1)` seconds left starts one background refresh.

### Routing projection

Disabling cache retention does not disable DNS routing projection. An accepted uncacheable positive answer (including `fixed_domain_ttl: 0`) uses the minimum positive non-OPT wire TTL for projection, falling back to 60 seconds when all such TTLs are zero. This does not rewrite the reply or make it cacheable. Cache-hit remaining lifetimes and served-stale lifetimes are unchanged.

## Parsing rules

### Scalars and comments

A scalar value extends to the end of its physical line and splits only at the key colon, so bare IPv6 endpoints and `client_subnet: auto(9.9.9.9)` stay intact. Exactly one matched enclosing quote pair is removed. An opened scalar quote must close on the same line. Malformed quotes fail the configuration.

For scalar settings, only an unquoted token-head `#` starts a comment. `use_host: /tmp/a#b` selects the literal path `/tmp/a#b` with `legacy-glued-hash`; write `use_host: /tmp/a # comment` for a comment. Repeated `use_host` declarations retain source order and existing deduplication.

### Boolean values

`optimistic_cache` accepts `true`, `yes`, `1`, `on`, `false`, `no`, `0` and `off` in any case. Any other value turns the cache off and emits a diagnostic.

For `optimistic_cache`, the shorthands `t`, `y`, `f` and `n` still mean false, but emit `legacy-bool-shorthand`. Use `true` or `false`.

### Unknown and removed keys

Unknown keys, blocks and statements inside `dns` produce `unknown-key`, `unknown-block` or `unknown-statement` warnings and are ignored. `dns.routing` accepts only `request` and `response` blocks.

`hosts_file` was removed; use `use_host` paths instead. A configuration that still sets it fails with `removed-dns-hosts-file`.

## Legacy conversion

The compatibility schema retains flat `routing.rules` entries with `domain` and `upstream`, plus a named `fallback`. They are structured compatibility fields, not additional statements in the current dae syntax. `suffix:`, `keyword:`, `full:`, and `regex:` prefixes select the matcher; a bare legacy domain is an exact `full` match.

Structured YAML, TOML or JSON input cannot carry request or response rules: `dns.routing.request` and `dns.routing.response` must be absent or `null`. Write those rules in dae.

Effective request selection follows this precedence:

1. Nonempty new-style `request.rules` selects those rules and their fallback, ignoring all legacy fields.
2. Otherwise, nonempty legacy `rules` are converted. Their verbatim legacy fallback wins even over a separately populated new-style fallback.
3. Without either rule set, use the configured request routing. Only when its fallback is `Upstream("default")` does a legacy fallback other than `""`, `"upstream"`, or `"default"` replace it.

The `"upstream"` sentinel is ignored only in the third branch; with legacy rules it is an ordinary named target requiring a declaration. Legacy structured targets are ASCII-lowercased and matched as names, without keyword interpretation.

Validation diagnostics preserve original field paths: new-style rules and fallbacks use `dns.routing.request.rules[i].action` and `dns.routing.request.fallback`; converted legacy rules use `dns.routing.rules[i].upstream`; converted or promoted fallbacks use `dns.routing.fallback`. With active legacy rules, an undeclared default `upstream` fallback reports `missing-dns-fallback`, an undeclared empty fallback reports `empty-dns-fallback`, and other undeclared targets report `unknown-dns-upstream`. These diagnostics retain field paths but do not echo target names or list declared names. Omitting the legacy fallback is equivalent to explicitly setting `upstream`; either remains valid when that upstream is declared. Empty and `upstream` sentinels remain ignored when no legacy rules are active.

## Related docs

- [DNS design](../design/dns.md)
- [Experimental reference (`store_dns`)](./experimental.md)
- [Global reference](./global.md)
