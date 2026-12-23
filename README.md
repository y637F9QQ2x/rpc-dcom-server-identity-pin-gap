# Server Identity Pin Gap

Server Identity Pin Gap turns structured RPC/DCOM client analysis into a
per-call-site server-identity pin-gap verdict. A client that issues an outbound
RPC or DCOM call and trusts whoever answers, without pinning the identity of the
server it talks to, is a confused deputy: a rogue server that registers the
endpoint first, or wins the Endpoint Mapper race, takes over the real server's
identity. For every client binding or unmarshal site the plugin
correlates three facts that an exporter or script supplies from its Binary Ninja
analysis (in the JSON format documented under Input format), and emits one
named verdict:

1. the binding family: an RPC client binding (`RpcBindingFromStringBinding`,
   `RpcStringBindingCompose`, `RpcBindingCreate`) or a DCOM unmarshal
   (`CoUnmarshalInterface`, `CoGetInstanceFromIStorage`, `CoGetObject`), as
   opposed to an ordinary in-process call;
2. the server-identity pin from the authentication-info and `RPC_SECURITY_QOS`
   argument slice: the requested authentication level, and whether the QOS names
   the expected server (a `RequiredServerSid` or a concrete SPN), or, for DCOM,
   whether the exporter / launch identity is pinned instead of trusting a wire
   OBJREF; and
3. guard dominance and reach: whether the pin, when present, dominates the
   privileged call or returned-handle use, and whether the unpinned path reaches
   a privileged sink at all.

When an attacker-reachable binding or unmarshal reaches a privileged sink
without a server-identity pin on the dominating path, the plugin reports a
pin gap. It encodes the documented Microsoft semantics so it does not
over-report: `RPC_C_AUTHN_LEVEL_DEFAULT` is the runtime default and not missing
authentication, and the runtime may upgrade a low requested level, so the
verdict keys on the absence of a server-identity pin rather than on an exact
requested level.

The analysis is detection only. It names a missing check and emits no exploit,
coercion request or connection. It parses no bytes: it consumes the analysis
data the caller supplies, so it runs offline on any platform.

## Installation

Install from the Binary Ninja Extension Manager (Plugins > Manage Extensions),
or clone this repository into your user plugins folder:

- Linux: `~/.binaryninja/plugins`
- macOS: `~/Library/Application Support/Binary Ninja/plugins`
- Windows: `%APPDATA%\Binary Ninja\plugins`

The plugin has no runtime dependencies beyond Binary Ninja and the Python
standard library.

## Input format

The plugin consumes one client module as a JSON object. Any exporter or script
that supplies these facts from a Binary Ninja analysis can produce it:

```json
{
  "module": "appxdeploymentclient.dll",
  "sites": [
    {
      "site": "0x180001200",
      "callee": "RpcBindingFromStringBinding",
      "function": "DeployPackage",
      "set_auth_info": false,
      "authn_level": "RPC_C_AUTHN_LEVEL_NONE",
      "required_server_sid": false,
      "server_princ_name": "",
      "privileged_sink": "NdrClientCall",
      "reaches_privileged": true,
      "pin_dominates_sink": false
    }
  ]
}
```

Every field except `callee` is optional. For an RPC binding, when no auth-info
or QOS fields are supplied at all the site is reported `unresolved` rather than
guessed. For a DCOM unmarshal, `attacker_reachable: false` marks a trusted or
in-process source and is reported `not-applicable`; `exporter_pinned: true`
marks a pinned exporter. A `privileged_sink` name implies `reaches_privileged`
when the latter is absent. A recognizable `authn_level` implies `set_auth_info`
when the latter is absent or `null` (only a SetAuthInfo call sets a level).
`required_server_sid` may be a flag or the SID string itself (`S-1-...`). A
tri-state flag (`attacker_reachable`, `reaches_privileged`,
`pin_dominates_sink`) given as `null` or an unrecognized value such as
`"unknown"` is treated as absent (unknown), not as `false`.

`callee` may be the plain API name or the spelling Binary Ninja shows for an
import or thunk: a module prefix (`RPCRT4!RpcBindingFromStringBindingW`), an
import-table prefix (`__imp_`, `__imp__`, `imp_`), a thunk prefix (`j_`) and an
x86 stdcall `@N` suffix (`_RpcBindingFromStringBindingW@8`) are all folded to
the same API.

`authn_service` (optional) is the `RPC_C_AUTHN_*` authentication service passed
to `RpcBindingSetAuthInfo(Ex)`, as an integer (decimal or `0x` hex) or a
constant name in any case or separator spelling (`RPC_C_AUTHN_WINNT`,
`rpc-c-authn-winnt`, `winnt`, `ntlm`, `ntlmssp`); an annotated value such as
`10 (RPC_C_AUTHN_WINNT)` is read by its leading part. Under `RPC_C_AUTHN_WINNT`
(10, NTLM) or `RPC_C_AUTHN_DEFAULT` (`0xFFFFFFFF` or -1, which the RPC runtime
maps to NTLM) the server principal name is not verified (there is no mutual
authentication), so a `server_princ_name` does not count as a server-identity
pin there; only a `required_server_sid` does, and the row says so in its
reasons. Under `RPC_C_AUTHN_NONE` (0) nothing is authenticated: the binding is
treated as unauthenticated, and neither a `server_princ_name` nor a
`required_server_sid` counts as a pin. Any other service, or an absent or
unrecognized `authn_service`, leaves the SPN counted as before.

## Usage

Run the commands from the `Plugins > Server Identity Pin Gap` menu:

- `Plugins > Server Identity Pin Gap > Analyze Module for Server-Identity Pin Gaps...`
  loads an exported module analysis JSON file and shows the pin-gap report.
- `Plugins > Server Identity Pin Gap > Analyze Server-Identity Pin Gaps from View Metadata`
  analyzes analysis data stored in this view's metadata (under
  `rpc_dcom_server_identity_pin_gap.module`), which an exporter or script can
  write. When the key is present but unreadable (not valid JSON or not a JSON
  object) the reason is logged at warn level.
- `Plugins > Server Identity Pin Gap > Export Server-Identity Pin Gap Report...`
  loads an analysis JSON file and writes the full report as JSON.
- `Plugins > Server Identity Pin Gap > Export Server-Identity Pin Gap Report from View Metadata...`
  writes the full report as JSON for the analysis data stored in this view's
  metadata.

Each report ranks gaps first. The Markdown and JSON reports give, per call site,
the containing function, the verdict, a score, the binding family, the
authentication level, whether the server identity is pinned, the reachable
privileged sink, and the decisive reason (in Markdown, preceded by the reason a
supplied server identity was not counted, when that applies). The plain-text
view lists each call site with its containing function, verdict, score, binding
family and every reason.

### Verdicts

| Verdict | Meaning |
| --- | --- |
| `pin-gap` | an attacker-reachable binding/unmarshal reaches a privileged sink with no server-identity pin on the dominating path |
| `likely-pin-gap` | the same, but the reach or the attacker-reachability is unconfirmed; also emitted when a pin is present but whether it dominates the privileged call was not supplied |
| `weak-pin` | the server identity is named, but the channel is below PKT_INTEGRITY or unresolved |
| `unresolved` | an RPC binding with no auth-info / QOS slice supplied |
| `pinned` | RPC: the server identity is pinned at PKT_INTEGRITY or higher and dominates the call; DCOM: the exporter/launch identity is pinned and dominates the use |
| `no-sink` | a binding/unmarshal that reaches no privileged call or returned-handle use |
| `not-applicable` | the callee is not a client binding/unmarshal, or the unmarshal source is trusted |

## Settings

Settings live under `Settings > Server Identity Pin Gap`:

| Key | Title |
| --- | --- |
| `rpc_dcom_server_identity_pin_gap.showReport` | Show report |
| `rpc_dcom_server_identity_pin_gap.includePinnedSites` | Include pinned and not-applicable sites |

## Limitations

- The quality of a row depends on the accuracy of the supplied analysis: the
  binding/unmarshal callee, the auth-info/QOS backward slice, the reach to a
  privileged sink, and the guard dominance are all taken as given. The plugin
  composes those facts, it does not recover them from the binary.
- The requested authentication level can under-report: the RPC runtime may
  upgrade a level, so a `weak-pin` may be stronger at run time. The plugin keys
  the hard gap on the absence of a server-identity pin, not on the level alone.
- The binding table covers the common RPC binding and COM/DCOM unmarshal APIs;
  an unrecognized callee is reported `not-applicable`.
- Whether a DCOM unmarshal source is attacker-reachable, and whether a pin
  dominates the privileged use, are the hard inputs to get right; when they are
  absent the plugin reports `likely-pin-gap` rather than guessing a hard gap.
- Input size is capped. At most 65536 sites per module are analyzed; a longer
  list is truncated, and the report says so ("at least N sites") and logs it at
  warn level. A text field (callee, site, function, module, sink) longer than
  4096 characters is rejected as malformed input and the analysis stops with an
  error. A `server_princ_name` longer than 4096 characters is not rejected but
  ignored: it does not count as a pin, and the row's reasons say so. An analysis JSON file larger than 16 MiB is not read.

## Prior art

This plugin computes a static, per-call-site, client-side server-identity
pin-gap verdict. The tools below address nearby problems; they are credited here
and no code is taken from any of them.

- RPC-Racer / RPC-Recon (https://github.com/SafeBreach-Labs/RPC-Racer,
  SafeBreach Labs / Ron Ben Yizhak, BSD-3-Clause) are offensive live-system
  tools that register a rogue RPC interface and win the Endpoint Mapper race
  (CVE-2025-49760), and that scan the Endpoint Mapper and process memory at run
  time; neither statically analyzes a client binary for a server-identity pin
  gap. This plugin is the static, client-binary mirror of that attack class.
- NtObjectManager / sandbox-attacksurface-analysis-tools
  (https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools,
  James Forshaw / Google Project Zero, Apache-2.0) parses RPC servers and
  generates clients so a researcher can build one; it does not audit an existing
  client binary for a missing authentication level or server-identity pin.
- RpcView (https://github.com/silverf0x/RpcView, Jean-Marie Borello and
  colleagues, GPL-3.0) is a live-process RPC interface explorer and IDL
  decompiler; it shows server security callbacks, not a client-side pin verdict.
  It is a read-only reference here.
- Mole (https://github.com/cyber-defence-campus/mole, Cyber-Defence-Campus,
  Apache-2.0) is a Binary Ninja plugin for generic MLIL-SSA source-to-sink
  backward slicing; it provides the slicing primitive but no binding-site, QOS
  authentication-level or server-identity-pin semantics.

No code from these projects is used; this implementation follows the public
Microsoft Learn and [MS-RPCE] / [MS-DCOM] documentation and the public CWE
definitions (CWE-295, CWE-300, CWE-940, CWE-441).
This project is not affiliated with or endorsed by any of them. The concept
lineage (the privileged client that trusts a rogue server) is Kaspersky's
PhantomRPC and SafeBreach's Endpoint Mapper poisoning research.

## Development

Run the tests the way CI does, under CPython 3.10 to 3.13:

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

The core is pure standard-library Python with no Binary Ninja dependency; the
tests run against a small stand-in for the Binary Ninja API in
`tests/fake_binaryninja/`.

Opt-in environment variables for the tests:

| Variable | Effect |
| --- | --- |
| `BN_INSTALL_DIR` | path to a Binary Ninja installation, so `tests/test_api_conformance.py` can check the API surface instead of skipping |
| `RPC_DCOM_SERVER_IDENTITY_PIN_GAP_PERF` | gate for opt-in wall-clock timing checks; the default suite ships none, and any added later must sit behind this variable so shared CI runners never fail on timing |

## License

MIT. Third-party material kept in this repository, each under its own notice:

- `.github/workflows/release.yml` is copied unmodified from the Binary Ninja
  sample plugin (`Vector35/sample_plugin`, MIT); see `.github/PROVENANCE.md`.
- `tests/fake_binaryninja/` is a small stand-in for the Binary Ninja Python API
  (`Vector35/binaryninja-api`, MIT); see `tests/fake_binaryninja/PROVENANCE.md`.

MIT, see [LICENSE](LICENSE).
