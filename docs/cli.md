# Command-line reference

`lorica --help`, and `--help` after any command, prints the options the
binary you run actually accepts; this page is the overview.

```
lorica [OPTIONS] [COMMAND]

Options:
  --data-dir <PATH>                 Data directory (default: /var/lib/lorica)
  --management-port <PORT>          Dashboard/API port, loopback only (default: 9443)
  --http-port <PORT>                HTTP proxy port (default: 8080)
  --https-port <PORT>               HTTPS proxy port (default: 8443)
  --workers <N|auto>                Worker processes (default: 0 = single-process)
  --upstream-crl-file <PATH>        CRL checked against upstream server certificates
  --log-level <LEVEL>               Log level until the stored setting is read (default: info)
  --log-format <FORMAT>             Log format: json (default) or text
  --log-file <PATH>                 Log to file (in addition to stdout)
  --cluster-listen <HOST:PORT>      Serve the cluster plane (makes this node a control plane)
  --cluster-enrollment-listen <H:P> Enrollment listener bind (default: next port on the same host)
  --cluster-advertise <HOST>        Name followers dial, the SAN of the control-plane certificate
  --cluster-listen-any              Allow a wildcard host on the two listeners (never by accident)
  --cluster-auto-activate           Enrolled nodes become Active without operator approval (off)
  --automation-listen <HOST:PORT>   Serve the automation API (opt-in; needs a non-empty allowlist, refused on a follower)
  --automation-listen-any           Allow a wildcard host on the automation listener (never by accident)
  --version                         Print version

Commands:
  rotate-key                        Re-encrypt every stored secret under a new master key
  unban <IP>                        Lift a ban through the local management API
  upgrade --binary <PATH>           Hot binary upgrade (signature-verified, zero downtime)
  upgrade --preview                 Print what an upgrade would do on this node, upload nothing
  cluster init                      Generate the fleet CA on this control plane
  cluster token --node-name <NAME>  Mint a join token (SuperAdmin), printed once
  cluster join --control-plane <H:P> --token-file <PATH>
                                    Redeem a token and persist this node's fleet identity
  cluster status                    This node's fleet role and, with credentials, the live roster
  cluster break-glass [--close]     Re-enable local edits on a follower for a bounded window
  cluster leave                     Wipe this node's fleet identity (SuperAdmin, or proof of revocation)
  automation token create --name <NAME> --scope <SCOPE>... [--hostname <PATTERN>]...
                                    Mint a scoped automation token (SuperAdmin), printed once
  mcp token create --tier <TIER>    Front end over the above: one MCP tier's scopes, and its blast radius
```

Every command that needs the admin password reads it from `--password-file`
(mode 0600), `--password-stdin` or `LORICA_ADMIN_PASSWORD`; `--password` on
argv only prints a warning. `cluster join` accepts a token only from a file,
stdin or `LORICA_JOIN_TOKEN`. `automation token create` writes the token
alone on standard output (the `public_id` and expiry go to stderr), so
`> /run/secret` or a pipe into a secret store captures exactly the
credential; it has no `--token` flag, the secret is only ever an output.
`upgrade` prints the node's upgrade preview on standard error before it
uploads (since 1.11.0): the drain delay `worker_drain_timeout_s` sets, whether
an earlier generation still drains, and per stream the connections open now
and what the upgrade does to them, since 1.12.0 split into the
connections the live transfer would hand over and those that drain.
`upgrade --preview` (since 1.12.0) also prints the last upgrade's report
this process received (`docs/hot-upgrade.md`).
The global `--data-dir` goes before the subcommand.
