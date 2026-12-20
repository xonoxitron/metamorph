# Pre-auth RCE: the shortest path to the root machine

Unauthenticated and pre-authentication remote code execution is the highest-value outcome in
offensive security: no credentials, no user interaction, network reachability, and a direct
path to the service account and often to root. It is also where KEV density is highest and
where a CVE factory pays best.

This playbook is the deep specialization. Use it in Stage **M** to choose a pre-auth surface,
in Stage **O** to make the exploit survive the network, and in Stage **R** to fan a single
root cause into the whole product family.

Rule: **pre-auth first**. Before modeling an authenticated bug, ask whether the same invariant
is reachable earlier in the request path.

---

## 1. Reachability is the primitive

| Reachability | Value | Why |
|---|---|---|
| Internet, no auth, default config | highest | KEV-class, mass exploitation |
| Internet, no auth, non-default feature | high | still a one-request chain |
| Internet, low-priv account | medium | credential or session needed |
| Internal, no auth | high in an intrusion | pivot after initial access |
| Local, no auth | medium | privilege escalation or container escape |
| Local, authenticated | low | commodity |

Map the request path from packet to sink and mark every authentication, authorization, WAF,
and normalization step. A sink behind a `if (authenticated)` block is not pre-auth, even if
the parameter is parsed earlier. Verify with a request that has no cookie, no token, and no
session state.

---

## 2. Surface taxonomy

### HTTP and its layers

| Surface | Pre-auth classes | Notes |
|---|---|---|
| TLS record/handshake | parser memory corruption, Heartbleed-class over-reads | rarely fuzzed by app teams |
| HTTP/1.1 request line and headers | CL/TE desync, header injection, path confusion | proxies and backends disagree |
| HTTP/2 | HPACK, CONTINUATION flood, rapid reset, h2c upgrade | downgrade to HTTP/1.1 creates desync |
| Multipart | boundary parsing, filename traversal, nested parts | upload endpoints often pre-auth |
| Chunked encoding | CL.0, TE.0, obfuscated TE | front-end/back-end parser gap |
| WebSocket | handshake smuggling, frame parsing, origin checks | upgrades bypass some filters |
| gRPC/protobuf | length and type parsing, reflection | HTTP/2 based, often internal |
| SOAP/XML | XXE, XSLT, deserialization | legacy but exposed |
| JSON/JS parsers | prototype pollution, deep nesting, number edge cases | Node and Java stacks |
| Cookies/session | signed-cookie confusion, compression oracles | pre-auth session parsing |
| JWT | `alg:none`, algorithm confusion, `kid` traversal, `jku`/`x5u` | keys and headers are attacker input |
| SAML/OIDC | XML signature wrapping, redirect_uri, response_mode | identity is pre-auth by definition |

### Appliance and protocol surfaces

| Family | Pre-auth classes |
|---|---|
| VPN and SSL-VPN | pre-auth parsers, path traversal, command injection |
| Load balancers and ADC | request smuggling, config injection, TLS parsing |
| WAF and API gateway | rule bypass, parser differential, auth offload mistakes |
| Mail (SMTP/IMAP/POP) | command injection, parser overflow, auth state confusion |
| DNS | parser bugs, zone transfer, cache poisoning |
| SMB/NFS | pre-auth protocol parsers, path traversal |
| RDP/VNC | pre-auth negotiation parsers |
| MQTT/CoAP/AMQP | broker parsers, auth bypass |
| Industrial (Modbus, DNP3, OPC UA) | protocol parsers, unauthenticated writes |
| Backup and file transfer | pre-auth upload, path traversal, deserialization |

---

## 3. The pre-auth bug classes that keep paying

### Parser memory corruption

- Length fields, TLV, nested containers, and decompression are the highest-yield.
- Network parsers often run before authentication, in a worker with a short timeout.
- A crash is cheap; a controlled write over a persistent connection is a root machine.

### Deserialization before auth

| Stack | Pre-auth path | Gadget direction |
|---|---|---|
| Java | JNDI lookup, RMI/LDAP, `readObject` on a filter | `TemplatesImpl`, `JRMPClient`, LDAP remote codebase |
| .NET | ViewState, `BinaryFormatter`, `ObjectStateFormatter` | machineKey or gadget chain, `ObjectDataProvider` |
| PHP | `unserialize`, session handlers, phar metadata | magic methods, gadget chains, `php_filter_chain` |
| Python | `pickle`, `yaml.load`, `eval` | `__reduce__`, `!!python/object` |
| Ruby | `Marshal.load`, ERB | gadget chains, `Gem::Requirement` |
| Node | `node-serialize`, `vm`, prototype pollution | IIFE, `child_process`, `NODE_OPTIONS` |

### Auth bypass that becomes RCE

- JWT header trust (`jku`, `x5u`, `kid` path traversal), algorithm confusion, `alg:none`.
- SAML XML signature wrapping and comment truncation.
- OIDC `redirect_uri` and `response_mode` confusion, mix-up attacks.
- Path normalization differences between proxy and app, `..;/`, Unicode, double encoding.
- Header-based auth offload: trusting `X-Forwarded-*`, `X-User`, `Authorization` parsing gaps.
- Cookie signing with a default or leaked key.

### Injection that is reachable without auth

- Command injection in ping, traceroute, DNS lookup, image resize, PDF render, backup paths.
- Template injection in preview, error, email, or password-reset templates.
- SQL injection to file write or command execution (`INTO OUTFILE`, `xp_cmdshell`, `COPY PROGRAM`).
- LDAP and XPath injection in login and search.
- SSRF to internal admin planes, metadata, Redis, or a second pre-auth service.

---

## 4. Bleeding-edge request-layer techniques

### HTTP desync

| Variant | Idea |
|---|---|
| CL.TE | front end uses Content-Length, back end uses Transfer-Encoding |
| TE.CL | front end uses Transfer-Encoding, back end uses Content-Length |
| TE.TE | both accept TE but parse obfuscation differently |
| CL.0 | front end ignores the body length, back end treats it as a request |
| TE.0 | chunked body is treated as a new request by the next hop |
| h2c smuggling | upgrade to cleartext HTTP/2 bypasses header-based auth |
| HTTP/2 downgrade | h2 to h1 translation creates CL/TE disagreements |
| Browser-powered desync | a victim browser sends the poisoned request |

Use desync to reach an internal admin endpoint, poison the response queue, or bypass an
auth proxy. Prove the desync with a timing or differential oracle before building a chain.

### Parser differentials

- Front end and back end disagree on path, header casing, duplicate headers, whitespace,
  chunk extensions, or body framing.
- A WAF that normalizes differently from the app is a bypass, not a bug in the app.
- Test each hop separately, then test the combination.

### State machines and connection reuse

- Pre-auth bugs often live in the transition from handshake to request, or from one request
  to the next on a keep-alive connection.
- Desync, request tunnelling, and connection pool poisoning all exploit connection state.
- A per-connection heap layout is more predictable than a per-request one.

### Identity pre-auth

- JWT: try `alg:none`, HS256 with the public key as secret, `kid` traversal to a known file,
  `jku` to an attacker JWKS, and claim confusion (`sub`, `aud`, `iss`, `scope`).
- SAML: signature wrapping, comment truncation, `RelayState` injection, XXE in assertions.
- OIDC: redirect URI confusion, response mode, nonce reuse, mix-up between providers.
- Session cookies: compression oracles, weak signing keys, deserialization of cookie values.

---

## 5. From network bug to root machine

Pre-auth RCE usually lands as a service account, not root. The root machine is a ladder:

```
network parser -> service RCE -> local recon -> credential or kernel -> root -> persistence
```

| Step | Options |
|---|---|
| Service to host | container escape, mounted socket, host PID, `CAP_SYS_ADMIN`, writable host path |
| Host user to root | kernel exploit, sudo/capabilities, SUID, cron/systemd, credentials |
| Cloud workload | metadata token, role chain, secret store |
| Persistence | service, systemd, cron, implant in an appliance |
| Lateral | management plane, CI runner, identity provider, backup server |

Plan the post-exploitation path **before** burning the pre-auth bug. A one-shot RCE with no
root path is a foothold, not a root machine.

---

## 6. Exploiting over the network

- Keep the connection alive. A persistent connection preserves heap state and avoids
  re-handshake costs.
- Groom with parallel connections when the allocator is per-connection; keep the winning
  connection idle.
- Account for timeouts, retries, and load-balancer affinity. Pin the connection when possible.
- Build a trigger that is idempotent or reconnect-safe; a crash-only primitive needs a
  restart window.
- Measure reliability over real network conditions, not loopback. Report N and failure modes.
- Capture the exact bytes. A chain that depends on a proxy rewrite is not portable.

---

## 7. CVE factory: one root cause, many products

Pre-auth bugs cluster. After the first root cause:

1. Identify the vulnerable function or code shape.
2. Search the vendor's other products, firmware images, and SDKs for the same shape.
3. Search integrators and OEM rebrands; the same appliance is often sold under five names.
4. Search downstream forks and bundled copies (OpenSSL, libxml2, curl, busybox).
5. Diff every patch that touched the function; incomplete fixes are the next CVE.
6. Sweep the protocol family: if one HTTP/2 stack mishandles CONTINUATION, test the others.

Record each variant as a separate dossier with its own affected range and novelty sweep. A
CVE factory is a variant pipeline, not a spray of guesses.

---

## 8. Lab and harness

| Target | Harness |
|---|---|
| HTTP/1.1 desync | raw sockets, two-hop proxy (nginx/haproxy) in front of the app |
| HTTP/2 | h2 client with custom frames, h2c upgrade, downgrade proxy |
| TLS parser | `openssl s_client`, custom record writer, memory sanitizer build |
| Multipart | byte-level body generator, boundary fuzzing |
| Java deser | local `ysoserial` equivalent, JNDI/LDAP server |
| .NET ViewState | machineKey fixture, `ysoserial.net` style chain |
| PHP | `php_filter_chain` generator, local include harness |
| Appliance | firmware extraction, QEMU user-mode or full-system, serial console |

Capture PCAP for every run. A network exploit without its bytes is not reproducible.

---

## 9. Detection and telemetry

- WAF and access logs: unusual CL/TE, duplicate headers, h2c upgrades, long paths.
- Crash loops, worker restarts, core dumps, supervisor backoff.
- Deserialization errors, JNDI/LDAP egress, DNS lookups from an app server.
- New processes, child shells, temp files, and outbound connections from the service account.
- Identity logs: `alg` changes, `kid` paths, `jku` hosts, SAML signature errors.

A pre-auth exploit that crashes the worker on every attempt is a detection, not a capability.

---

## 10. Checklist

- [ ] Request path mapped from packet to sink, with every auth and normalization step.
- [ ] Trigger sent with no cookie, token, or session state.
- [ ] Parser differentials tested at each hop, not only at the origin.
- [ ] Desync or state-machine oracle proven before chaining.
- [ ] Heap or allocator behavior characterized over the network.
- [ ] Root path planned (service, container, host, cloud).
- [ ] Reliability measured with real network conditions and N >= 20.
- [ ] Variant sweep across products, OEMs, forks, and SDKs.
- [ ] KEV and EPSS used to prioritize the surface and the variants.
- [ ] Telemetry recorded: what the target logs on success and on failure.
