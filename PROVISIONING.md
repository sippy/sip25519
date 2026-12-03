# Provisioning example: Sippy B2BUA

This is an informative example for an implementation that includes
`sip25519-key`, not a protocol dependency. Use a private directory on each host.
Each operator generates their own secret; only the output of `public` crosses
the provisioning boundary.

On the client:

```sh
sip25519-key generate --type ristretto255 --out client.key
sip25519-key public --private client.key
```

On the server, independently:

```sh
sip25519-key generate --type ristretto255 --out server.key
sip25519-key public --private server.key
```

Exchange the public outputs over an authenticated channel. On the server, place
the following command's **output** in the client trust file for the intended
realm. On the client, place the second command's output in the server pin file
for the expected peer:

```sh
sip25519-key trust-entry --algo R25519-SCHNORR-SHA256 --identity alice --pubkey "$CLIENT_PUBLIC"
sip25519-key peer-pin --algo R25519-SCHNORR-SHA256 --peer sip.example.net --pubkey "$SERVER_PUBLIC"
```

Each command prints a public record; it does not install or activate it.
Configure `clientkey` and `serverkey` only on their respective hosts. For
planned rotation, add the new public record alongside the old one, reload the
verifiers, switch the private key, and retire the old record after migration.
For compromise, revoke the affected record without waiting for an overlap
window.

The Sippy private file is an unencrypted typed envelope (or a legacy raw file),
**not** the wire representation. Protect it with owner-only permissions. On the
wire, public keys and proofs use unpadded base64url. The 64-byte
client-challenge limit in this implementation, its nonce format, and its cache
limits are local policies. Origin-server INVITE and client-side proxy
authentication support should not be taken as a claim of a proxy-server
implementation or of independent interoperability.
