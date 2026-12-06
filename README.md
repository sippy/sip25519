[![Build](https://github.com/sippy/sip25519/actions/workflows/build.yml/badge.svg)](https://github.com/sippy/sip25519/actions/workflows/build.yml)

<!-- Generated content below. Edit README.md.pre for the preamble. -->

[Informative provisioning example for Sippy B2BUA](PROVISIONING.md)

Edit the unversioned draft XML; `VERSION` selects the two-digit draft revision.
`make` produces the submission XML in `build/` and renders the README and RFC
text from it.

Run `make` on the submission date. It stamps the generated XML with the
current UTC date, even without a clean build. To reproduce the checked-in
outputs instead, run `SOURCE_DATE_EPOCH=$(cat SNAPSHOT_EPOCH) make`.

## Revision -02 TODO: post-quantum SIP authentication

Design questions only; the published draft does not specify an ML-DSA mode.

- [ ] Define an ML-DSA-44 key identifier for `Authorization`. Evaluate unpadded
  base64url of SHA-256 over the entire raw public key (43 characters), or its
  first 16 digest bytes (22 characters). Do not use a raw public-key prefix.
  Use the identifier to select a trusted key for the identity and algorithm,
  not as proof of identity.
- [ ] Specify a binary body part for the 2,420-byte signature: use it alone
  when there is no application payload, or alongside SDP in `multipart/mixed`.
  Omit the 1,312-byte public key when provisioned; if carried in-band, specify
  how the verifier authenticates its binding to the caller.
- [ ] Define the signed transcript and test vectors: bind the algorithm, key
  identifier, challenge, request context, and exact application payload bytes
  without including the signature itself.
- [ ] Measure complete REGISTER and INVITE sizes and document transport choices
  that avoid relying on UDP fragmentation.

# SIP Digest Authentication with X25519 Shared Secrets and Ristretto255 Schnorr Proofs

*Internet-Draft: `draft-sip-digest-auth-x25519-ristretto255-schnorr-02`*

## Abstract

This document defines three Session Initiation Protocol (SIP) Digest authentication
algorithms that replace password-derived Digest secrets with public-key-based
authentication material. Two algorithms derive a response secret from an X25519 shared
secret, and one algorithm uses a Fiat-Shamir Schnorr proof over the ristretto255 group.

The mechanisms defined here preserve the existing SIP Digest challenge and authorization
header flow while adding Digest parameters that carry public keys and, optionally, an
authenticated server challenge proof.

## 1. Introduction

This document defines the following SIP Digest authentication algorithm tokens:

- `X25519-HKDF-SHA256`
- `X25519-HMAC-SHA256`
- `R25519-SCHNORR-SHA256`

The algorithms are intended for deployments where the User Agent Client (UAC) and User
Agent Server (UAS), or a proxy acting as the authenticating server, have pre-provisioned
trust in each other's public keys. They do not define certificate discovery, enrollment,
or authorization policy.

The X25519 algorithms derive authentication material from the shared secret computed by
[RFC7748] X25519. The ristretto255 algorithm uses a Schnorr-style non-interactive proof
over the group defined by [RFC9496].

`X25519-HKDF-SHA256` and `X25519-HMAC-SHA256` preserve the original SIP Digest flow: the
UAS sends a challenge and the UAC sends an authorization response after validating the
challenged server public key against local policy. `R25519-SCHNORR-SHA256` adds a new
capability: the UAC can request that the UAS pre-authenticate the challenge using
`server-response` before the UAC generates its own proof. This prevents an
unauthenticated man-in-the-middle attacker from causing the UAC to perform private-key
operations for attacker-generated challenges, reducing exposure to private-key
extraction attempts that rely on side channels or fault behavior during proof
generation.

The existing SIP Digest parameters, including `realm`, `username`, `nonce`, `uri`,
`qop`, `nc`, `cnonce`, and `response`, retain their existing Digest roles. This document
defines four new Digest parameters: `server-pubkey`, `client-pubkey`,
`client-challenge`, and `server-response`.

## 2. Motivation

Traditional SIP Digest authentication is based on a `username` and a shared password or
password-equivalent secret. This model is well suited to human subscriber authentication
and legacy provisioning systems, but it is a poor fit for many machine-to-machine SIP
deployments.

Machine-to-machine SIP authentication is often performed between systems, services,
trunks, gateways, proxies, application servers, Session Border Controllers (SBCs), and
other automated endpoints. These entities do not always naturally correspond to human
usernames and passwords. Password-based provisioning also creates operational issues:
shared secrets must be generated, distributed, rotated, stored, and protected by both
sides. A compromise of the verifier-side secret database can expose password-equivalent
material that can be used for impersonation.

Public-key authentication is often a better fit for these environments. Each endpoint
can be provisioned with a private key and a corresponding trusted public key. The
private key does not need to be shared with the peer, and the public key can be
distributed through configuration, inventory, orchestration, certificates, or another
trust-management system.

The mechanisms in this document use modern elliptic-curve primitives rather than older
RSA-based public-key schemes. X25519 and ristretto255 provide compact public keys and
authentication material, efficient constant-time implementations, and simpler fixed-size
encodings. These properties are useful for SIP deployments where authentication data is
carried in header fields and where endpoints may need to perform many authentication
operations per second.

The goal of these mechanisms is to support deployments where authorization is tied to
possession of a configured private key rather than knowledge of a shared password, while
preserving SIP Digest processing. This model also supports deployments where a request
is not accepted merely because it arrives from a particular network, IP address,
interface, trunk, or transport path. Instead, the receiver verifies cryptographic proof
that the sender possesses the private key corresponding to a trusted public key, and
then applies local authorization policy for that key, realm, endpoint, account, route,
or service.

SIP over TLS can provide transport confidentiality, transport integrity, and
transport-layer peer authentication. However, TLS authentication is tied to the
transport connection and does not by itself define SIP Digest identities, Digest `realm`
scoping, SIP authorization policy, or authentication of individual SIP requests and
entity bodies through the Digest `qop` model. The mechanisms in this document are
therefore complementary to TLS rather than replacements for it.

## 3. Conventions and Terminology

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**,
**SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **NOT RECOMMENDED**, **MAY**, and
**OPTIONAL** in this document are to be interpreted as described in BCP 14 [RFC2119]
[RFC8174] when, and only when, they appear in all capitals, as shown here.

- **UAC**: SIP User Agent Client.
- **UAS**: SIP User Agent Server.
- **X25519 public key**: A 32-octet raw X25519 public key as specified by [RFC7748].
- **ristretto255 public key**: A 32-octet compressed ristretto255 group element as specified by [RFC9496].
- **base64url**: Base64url encoding without padding, using the URL and filename safe alphabet from [RFC4648] Section 5.
- **digest-uri**: The value of the Digest `uri` parameter.
- **entity-body**: The SIP message body used for the `qop=auth-int` calculation.
- **SHA-256**: The SHA-256 hash function specified by [RFC6234].

## 4. Digest Parameters and Syntax

The parameters in this section extend the Digest `auth-param` syntax used by SIP Digest
authentication [RFC3261] [RFC8760]. Unless otherwise stated, each value is carried as a
quoted string containing an unpadded base64url value.

```abnf
base64url-char     = ALPHA / DIGIT / "-" / "_"
base64url-value    = 1*base64url-char
b64q               = DQUOTE base64url-value DQUOTE

server-pubkey      = "server-pubkey" EQUAL b64q
client-pubkey      = "client-pubkey" EQUAL b64q
client-challenge   = "client-challenge" EQUAL b64q
server-response    = "server-response" EQUAL b64q
```

`ALPHA`, `DIGIT`, and `DQUOTE` are defined by [RFC5234]. `EQUAL` is inherited from the
SIP grammar in [RFC3261].

All base64url values in this specification use the URL-safe alphabet without padding.
Unused low bits in the final character **MUST** be zero. A 32-octet public key is 43
characters; a 64-octet proof is 86. A SHA-256 response in hexadecimal is 64 lowercase
hex digits.

### 4.1. server-pubkey

The `server-pubkey` parameter is sent by the UAS in `WWW-Authenticate`, or by a proxy in
`Proxy-Authenticate`.

For `X25519-HKDF-SHA256` and `X25519-HMAC-SHA256`, it contains the raw 32-octet X25519
public key of the authenticating server. For `R25519-SCHNORR-SHA256`, it contains the
32-octet ristretto255 public key of the authenticating server.

A UAC receiving this parameter **MUST** verify that the decoded public key is trusted
for the challenged SIP realm, peer, route, outbound proxy, or configured authentication
domain before generating an authorization response.

### 4.2. client-pubkey

The `client-pubkey` parameter is sent by the UAC in `Authorization` or
`Proxy-Authorization`.

For `X25519-HKDF-SHA256` and `X25519-HMAC-SHA256`, it contains the raw 32-octet X25519
public key of the authenticating client. For `R25519-SCHNORR-SHA256`, it contains the
32-octet ristretto255 public key whose corresponding private scalar is proven by the
UAC.

A UAS receiving this parameter **MUST** verify that the decoded public key is trusted
for the claimed `username`, if present, and `realm`. If `username` is absent, the UAS
**MUST** verify that `client-pubkey` is trusted for the `realm` and for the applicable
account, subscriber, endpoint, authorization identity, or other local authorization
record.

### 4.3. client-challenge

The `client-challenge` parameter is sent by the UAC in an initial `Authorization` or
`Proxy-Authorization` header when requesting an authenticated server challenge. It
contains at least 128 bits of client-generated randomness.

The parameter is used by `R25519-SCHNORR-SHA256` to allow the UAS to prove possession of
the private scalar corresponding to `server-pubkey` in the 401 or 407 challenge
response. The UAS **MUST NOT** echo `client-challenge` in `WWW-Authenticate` or
`Proxy-Authenticate`.

The UAC **MUST** verify `server-response` using the locally remembered
`client-challenge` value that it generated and sent. The UAC **MUST NOT** use any
reflected or received `client-challenge` value from a response header when verifying
`server-response`.

### 4.4. server-response

The `server-response` parameter is sent by the UAS in `WWW-Authenticate`, or by a proxy
in `Proxy-Authenticate`, when responding to a request that contained `client-challenge`.

The value is `base64url(R || s)`, where `R` is a compressed ristretto255 commitment of
32 octets and `s` is a canonical scalar modulo the ristretto255 group order, encoded as
32 octets. The decoded value is therefore exactly 64 octets.

## 5. Transcript Encoding

All cryptographic transcripts defined by this document use the following deterministic
encoding to avoid ambiguity between adjacent SIP and Digest fields.

`Transcript(label, field-list)` is the octet string formed by concatenating the US-ASCII
`label`, a line feed (`%x0A`), and then, for each field in order:

1. the US-ASCII field name,
1. a colon (`%x3A`),
1. the decimal octet length of the field value encoded in US-ASCII without leading zeroes,
1. another colon,
1. the field value octets, and
1. a line feed.

Unless otherwise stated, SIP and Digest string fields are encoded exactly as their field
values appear after Digest quoted-string unescaping. Binary fields, including public
keys, shared secrets, commitments, scalars, and hash outputs, are encoded as their raw
octets when they are transcript fields. The final line feed is part of the transcript.

For `qop=auth`, the `body-hash` transcript field is the zero-length value. For
`qop=auth-int`, it is the raw 32-octet SHA-256 digest of the entity body, including for
an empty entity body.

In each formula below, the arguments after the transcript label are the literal,
case-sensitive field names in transmission order. Thus `K`, `Z`, `HA1`, `HA2`,
`T_srv_chal`, `T_uac`, `R_s`, and `R_c` are field names, not placeholders for names
chosen by the implementation. A nested transcript is its complete encoded octet string
including its final LF, not a hash of that string. For example the empty body-hash
record consists of the ASCII characters `body-hash:0:` followed by a single LF.

Text fields use their unescaped UTF-8 octets without normalization. The method and
digest-uri values are the request method and the Digest uri value, not a reconstructed
or normalized SIP URI. Check the latter against the request-target. Encode nc as the
eight ASCII hex digits as transmitted; compare nonce counts as integers for replay
checking. Binary inputs are never converted to printable hex or base64 for inclusion in
a transcript.

## 6. Common Digest Fields

The Digest fields `realm`, `username`, `nonce`, `uri`, `qop`, `nc`, `cnonce`, and
`response` retain their usual meanings in SIP Digest authentication, except as
explicitly stated in this section. For all algorithms in this document, `realm` is
**REQUIRED** and `qop=auth` and `qop=auth-int` are supported.

For the algorithms defined by this document, `username` is **OPTIONAL**. For all
calculations and transcripts defined by this document, an absent `username` is
equivalent to an explicitly empty username. All formulas that reference `username` use
the received username value if present, or a zero-length string if absent.

If `username` is present, it is an identity hint. The verifier **MAY** use it to select
an account, subscriber, endpoint, or authorization record. The verifier **MUST** still
verify that `client-pubkey` is trusted for the claimed `username` and `realm`. If
`username` is absent, the verifier **MUST** identify the peer by `client-pubkey` and
`realm` using local policy.

When `qop=auth-int` is used, the authentication calculation includes the entity-body
hash. For SIP `INVITE` requests carrying Session Description Protocol (SDP), this
provides integrity protection for the SDP body against attackers that cannot produce the
required authentication response.

The `response` value is algorithm-specific. The `X25519-HKDF-SHA256` and
`X25519-HMAC-SHA256` algorithms encode `response` as lowercase hexadecimal. The
`R25519-SCHNORR-SHA256` algorithm uses a different format: `response` is an unpadded
base64url encoding of the 64-octet Schnorr proof `R_c || s_c`.

## 7. Algorithm: X25519-HKDF-SHA256

### 7.1. Challenge

The UAS sends a Digest challenge with `algorithm=X25519-HKDF-SHA256` and
`server-pubkey`.

```text
WWW-Authenticate: Digest
    realm="sip.example.net",
    algorithm=X25519-HKDF-SHA256,
    nonce="NQ7x0vR3VnP0aK9fW6tDHA",
    qop="auth,auth-int",
    server-pubkey="3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08"
```

### 7.2. Authorization Response

The UAC sends a Digest authorization response with `client-pubkey`. The `username`
parameter **MAY** be omitted.

Example with `username` present:

```text
Authorization: Digest
    realm="sip.example.net",
    algorithm=X25519-HKDF-SHA256,
    nonce="NQ7x0vR3VnP0aK9fW6tDHA",
    uri="sip:bob@sip.example.net",
    qop=auth-int,
    nc=00000001,
    cnonce="0a1b2c3d4e5f6789",
    username="alice",
    client-pubkey="hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo",
    response="325656ece8c18f26b7f59c9bf44152f73e3f90b4bbc5976c6f7caea49a325416"
```

Example with `username` absent:

```text
Authorization: Digest
    realm="sip.example.net",
    algorithm=X25519-HKDF-SHA256,
    nonce="NQ7x0vR3VnP0aK9fW6tDHA",
    uri="sip:bob@sip.example.net",
    qop=auth,
    nc=00000001,
    cnonce="0a1b2c3d4e5f6789",
    client-pubkey="hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo",
    response="3c23fecd23acf2db932467162d855463e7c1220bc047a648a2d07b7643f29fb4"
```

### 7.3. Shared Secret Calculation

The UAC computes `Z = X25519(client-private-key, server-pubkey)`. The UAS computes `Z =
X25519(server-private-key, client-pubkey)`. Both sides **MUST** reject the exchange if
the computed X25519 shared secret is the all-zero value.

The Digest response key `K` is derived with HKDF-SHA256 [RFC5869]:

```pseudocode
salt = Transcript("SIP-Digest-X25519-HKDF-SHA256-salt-v1",
                  nonce, cnonce)

info = Transcript("SIP-Digest-X25519-HKDF-SHA256-info-v1",
                  algorithm, username, realm, nonce, cnonce,
                  server-pubkey, client-pubkey)

K = HKDF-SHA256(IKM = Z, salt = salt, info = info, L = 32)
```

### 7.4. Response Calculation

The `response` value is computed as follows:

```pseudocode
body-hash = ""                  ; for qop=auth
body-hash = SHA-256(entity-body) ; for qop=auth-int

HA1 = SHA-256(Transcript(
          "SIP-Digest-X25519-HKDF-SHA256-HA1-v1",
          username, realm, K))

HA2 = SHA-256(Transcript(
          "SIP-Digest-X25519-HKDF-SHA256-HA2-v1",
          method, digest-uri, qop, body-hash))

response = SHA-256(Transcript(
          "SIP-Digest-X25519-HKDF-SHA256-response-v1",
          HA1, nonce, nc, cnonce, qop, HA2))
```

The `response` value is encoded as lowercase hexadecimal SHA-256 output.

## 8. Algorithm: X25519-HMAC-SHA256

The `X25519-HMAC-SHA256` algorithm uses the same `server-pubkey` and `client-pubkey`
parameters as `X25519-HKDF-SHA256`, but computes the final `response` as an HMAC
[RFC2104] rather than as a Digest-style hash chain.

### 8.1. Challenge

The UAS sends a Digest challenge with `algorithm=X25519-HMAC-SHA256` and
`server-pubkey`.

```text
WWW-Authenticate: Digest
    realm="sip.example.net",
    algorithm=X25519-HMAC-SHA256,
    nonce="NQ7x0vR3VnP0aK9fW6tDHA",
    qop="auth,auth-int",
    server-pubkey="3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08"
```

### 8.2. Authorization Response

The UAC sends a Digest authorization response with `client-pubkey`. The `username`
parameter **MAY** be omitted.

Example with `username` present:

```text
Authorization: Digest
    realm="sip.example.net",
    algorithm=X25519-HMAC-SHA256,
    nonce="NQ7x0vR3VnP0aK9fW6tDHA",
    uri="sip:bob@sip.example.net",
    qop=auth-int,
    nc=00000001,
    cnonce="0a1b2c3d4e5f6789",
    username="alice",
    client-pubkey="hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo",
    response="d649d456bda37bd4ae174e7c159fcba01cef6ab0c5815c9a1145b066f9ab412a"
```

Example with `username` absent:

```text
Authorization: Digest
    realm="sip.example.net",
    algorithm=X25519-HMAC-SHA256,
    nonce="NQ7x0vR3VnP0aK9fW6tDHA",
    uri="sip:bob@sip.example.net",
    qop=auth,
    nc=00000001,
    cnonce="0a1b2c3d4e5f6789",
    client-pubkey="hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo",
    response="11b04499c4b2be6d464fa4e455860b289991a0bff53d3207e1be7f90f9b3154d"
```

### 8.3. Shared Secret Calculation

The UAC computes `Z = X25519(client-private-key, server-pubkey)`. The UAS computes `Z =
X25519(server-private-key, client-pubkey)`. Both sides **MUST** reject the exchange if
the computed X25519 shared secret is the all-zero value.

```pseudocode
K = SHA-256(Transcript(
        "SIP-Digest-X25519-HMAC-SHA256-key-v1",
        Z, algorithm, username, realm, nonce, cnonce,
        server-pubkey, client-pubkey))
```

### 8.4. HMAC Transcript

```pseudocode
body-hash = ""                  ; for qop=auth
body-hash = SHA-256(entity-body) ; for qop=auth-int

transcript = Transcript(
        "SIP-Digest-X25519-HMAC-SHA256-response-v1",
        username, realm, nonce, nc, cnonce, qop,
        method, digest-uri, body-hash, server-pubkey, client-pubkey)

response = HMAC-SHA256(K, transcript)
```

The `response` value is encoded as lowercase hexadecimal HMAC-SHA256 output.

## 9. Algorithm: R25519-SCHNORR-SHA256

The `R25519-SCHNORR-SHA256` algorithm defines a Schnorr-style Fiat-Shamir
non-interactive proof of knowledge over the ristretto255 group. The UAC proves knowledge
of a scalar `x_c` corresponding to `client-pubkey = x_c * G`, where `G` is the canonical
ristretto255 base point.

### 9.1. Optional Authenticated Server Challenge Request

A UAC **MAY** request an authenticated server challenge by including `client-challenge`
in an initial request.

```text
INVITE sip:bob@sip.example.net SIP/2.0
Via: SIP/2.0/TLS client.example.org:5061;branch=z9hG4bK776asdhds
Max-Forwards: 70
From: "Alice" <sip:alice@example.org>;tag=1928301774
To: <sip:bob@sip.example.net>
Call-ID: a84b4c76e66710@example.org
CSeq: 314159 INVITE
Contact: <sip:alice@client.example.org:5061;transport=TLS>
Authorization: Digest algorithm=R25519-SCHNORR-SHA256,
 client-challenge="AAECAwQFBgcICQoLDA0ODxAREhMUFRYX"
Content-Type: application/sdp
Content-Length: 132

v=0
o=alice 2890844526 2890844526 IN IP4 192.0.2.1
s=-
c=IN IP4 192.0.2.1
t=0 0
m=audio 49170 RTP/AVP 0
a=rtpmap:0 PCMU/8000
```

This header does not authenticate the UAC. It only supplies freshness for an
authenticated server challenge. A UAC that sends `client-challenge` **MUST** remember
the value locally until it receives and verifies the corresponding `WWW-Authenticate` or
`Proxy-Authenticate` challenge, or until the transaction is abandoned. Keep origin (401)
and proxy (407) challenges separate. An unsolicited or invalid proof is rejected even
when a proof is optional. When policy requires a proof, do not fall back to a proofless
challenge or password Digest. Check the expected peer pin and any server proof before
using the client private key; no additional required-proof parameter is sent on the
wire.

### 9.2. Challenge

The UAS sends a Digest challenge with `algorithm=R25519-SCHNORR-SHA256` and
`server-pubkey`. If the request contained a valid `client-challenge`, the UAS **MAY**
include `server-response`.

```text
SIP/2.0 401 Unauthorized
Via: SIP/2.0/TLS client.example.org:5061;branch=z9hG4bK776asdhds
Max-Forwards: 69
From: "Alice" <sip:alice@example.org>;tag=1928301774
To: <sip:bob@sip.example.net>;tag=a6c85cf
Call-ID: a84b4c76e66710@example.org
CSeq: 314159 INVITE
WWW-Authenticate: Digest realm="sip.example.net",
 algorithm=R25519-SCHNORR-SHA256, nonce="NQ7x0vR3VnP0aK9fW6tDHA",
 qop="auth,auth-int",
 server-pubkey="XFWRz1KXFZAyD36fbaM8_5-j_qetB5CW9NNuppFIfzY",
 server-response="RPU1IJJuyB-9Wjh4Rb6334WpaiTs4Yc4vc-mp4IqF21txYIewsJEFO4EElmhsWlI1bAOoJaxGOM67luSytizAA"
Content-Length: 0
```

### 9.3. Authenticated Server Challenge Proof

When `server-response` is present, it proves possession of the private scalar
corresponding to `server-pubkey`. The UAS has private scalar `x_s` and public key `A_s =
x_s * G`, where `A_s` is `server-pubkey`.

```pseudocode
T_srv_chal = Transcript(
    "SIP-Digest-R25519-SCHNORR-SHA256-ServerChallenge-v1",
    algorithm, method, digest-uri, realm, nonce, qop-list,
    server-pubkey, client-challenge)

R_s = r_s * G
c_s = SHA-256(Transcript(
          "SIP-Digest-R25519-SCHNORR-SHA256-ServerChallenge-c-v1",
          T_srv_chal, R_s)) mod L
s_s = r_s + c_s * x_s mod L

server-response = base64url(R_s || s_s)
```

`r_s` is a fresh random scalar and `L` is the ristretto255 group order. For both Schnorr
proofs, interpret the 32 digest octets as an unsigned little-endian integer before
reducing modulo L. Encode s as exactly 32 little-endian octets. On verification reject s
greater than or equal to L rather than reducing it. Public keys and commitments must be
canonical ristretto255 encodings of non-identity points; choose a fresh nonzero signing
scalar.

The qop-list transcript field is the unquoted ASCII offer in its advertised order, not
the single qop selected for Authorization. In a signed challenge, emit one or both of
the tokens auth and auth-int separated by a single comma, without duplicates or
whitespace. Reject an invalid signed list; do not sort or normalize it.

The UAC verifies by recomputing the transcript and checking `s_s * G == R_s + c_s *
A_s`.

The UAC **MUST** reject the challenge if `server-response` is required by local policy
and is absent, malformed, invalid, not bound to the locally remembered
`client-challenge`, or not valid for the received `server-pubkey`.

### 9.4. Authorization Proof

The UAC sends a Digest authorization response with `client-pubkey`. The `username`
parameter **MAY** be omitted. The `response` parameter contains `base64url(R_c || s_c)`,
where `R_c` is a compressed ristretto255 commitment and `s_c` is a canonical scalar
modulo the group order. This differs from the hexadecimal Digest response values used by
the X25519 algorithms. The decoded value is exactly 64 octets.

```pseudocode
A_c = x_c * G
R_c = r_c * G

body-hash = ""                  ; for qop=auth
body-hash = SHA-256(entity-body) ; for qop=auth-int

T_uac = Transcript(
    "SIP-Digest-R25519-SCHNORR-SHA256-UAC-v1",
    algorithm, username, realm, nonce, nc, cnonce, qop,
    method, digest-uri, body-hash, server-pubkey, client-pubkey)

c_c = SHA-256(Transcript(
          "SIP-Digest-R25519-SCHNORR-SHA256-UAC-c-v1",
          T_uac, R_c)) mod L
s_c = r_c + c_c * x_c mod L

response = base64url(R_c || s_c)
```

The UAS decodes `A_c` from `client-pubkey`, reconstructs `T_uac` from the received
request and Digest parameters, and accepts only if `s_c * G == R_c + c_c * A_c`. The UAS
**MUST** reject malformed ristretto255 encodings, non-canonical scalars, invalid proof
lengths, and proofs that are not valid for the exact received transcript.

A proof generated for one method, URI, nonce, cnonce, nonce-count, qop value, realm,
server public key, client public key, or username value **MUST NOT** be accepted for
another. The proof also binds the body for auth-int; auth does not bind the body.

## 10. Verification Rules

A receiver **MUST** reject authentication if any of the following are true:

- `server-pubkey` is absent from the challenge;
- `client-pubkey` is absent from the authorization response;
- `realm` is absent from the challenge or authorization response;
- a public key is malformed for the selected algorithm;
- the peer public key is not trusted for the claimed identity or realm;
- `nonce` is expired, unknown, malformed, or already invalidated;
- `nc` does not increase monotonically for the nonce and client identity pair;
- `cnonce` is absent when `qop` is present;
- `qop` is unsupported;
- `response` is malformed; or
- `response` does not match or verify against the locally computed value.

For `R25519-SCHNORR-SHA256`, a receiver **MUST** also reject authentication if
`server-response` is malformed when present, is absent when required by local policy, or
does not verify against the locally remembered `client-challenge`.

A UAS **MUST NOT** authenticate a UAC merely because `client-pubkey` is present. The
`client-pubkey` value **MUST** be bound to a trusted identity, such as the `username` if
present, configured endpoint, account, subscriber, realm, or equivalent local
authorization record.

A UAC **MUST NOT** answer a challenge merely because `server-pubkey` is present. The
`server-pubkey` value **MUST** be present in the UAC's trusted key list for the
challenged peer, realm, outbound proxy, or service domain.

Implementations **MUST** reject algorithm identifiers other than those explicitly
defined by this document or locally configured for this mechanism.

## 11. Replay Protection

The UAS **MUST** generate nonces with sufficient entropy and unpredictability. For a new
authentication, track the highest accepted nc for the client public key within the nonce
context (realm, algorithm and server key). Changing cnonce or username does not start a
new counter. Advance it only after successful verification. An exact retransmission in
the same SIP transaction may receive the prior result without a second application
action; a changed request or credential **MUST NOT** inherit that result. This rule does
not require a specific cache or nonce representation.

The UAS **MUST** reject replayed tuples of `client-pubkey`, `nonce`, `nc`, and `cnonce`.
If `username` is present, the UAS **MAY** also include `username` in the replay cache
key. The UAS **SHOULD** expire nonces after a short interval and **SHOULD** bind nonces
to the challenged realm, selected algorithm, and `server-pubkey`.

The UAC **SHOULD** generate a fresh `client-challenge` for each initial authenticated
challenge request. The UAC **MUST NOT** accept a `server-response` generated for a
different `client-challenge`.

## 12. Body Integrity

When `qop=auth-int` is used, the entity-body hash is included in the authentication
calculation. For SIP requests carrying SDP, this protects the SDP body against
modification by an attacker that does not know the X25519-derived authentication secret
or cannot generate the required ristretto255 Schnorr proof.

If intermediaries are expected to modify the SDP body, `qop=auth-int` can fail unless
the modification happens before the UAC computes the authorization response or unless
the deployment performs separate authentication on each leg: a B2BUA verifies the
received body and computes a new proof or MAC over the outgoing body. Local policy
cannot make the original proof verify over changed bytes. Hash exactly the framed entity
octets, before decoding text, parsing SDP, translating line endings, or serializing a
parsed message.

## 13. Examples

The examples below are complete SIP transactions computed from the fixed test keys and
the deterministic commitment scalars in the vectors directory. Each follows the RFC 3261
authenticated-retry flow (sections 22.2 and 8.1.3.5): the UAC sends an initial INVITE,
receives a 401, sends an ACK for that 401 on the original branch with the original
numeric CSeq and the 401 To tag, then retransmits the INVITE with the Authorization on a
fresh branch with the CSeq incremented by one; the 200 OK (with the SDP answer and a
Contact) and the dialog ACK (new branch, the 200 To tag, targeting the 200 Contact)
complete the dialog. Every Content-Length is the exact octet count of the entity body
that follows. A separate, clearly labelled subsection shows the alternative no-username
Authorization; it is an alternative form, not a message in the transaction.

### 13.1. X25519-HKDF-SHA256 Transaction

Initial INVITE with an SDP offer and no credentials.

```text
INVITE sip:bob@sip.example.net SIP/2.0
Via: SIP/2.0/TLS client.example.org:5061;branch=z9hG4bK776asdhds
Max-Forwards: 70
From: "Alice" <sip:alice@example.org>;tag=1928301774
To: <sip:bob@sip.example.net>
Call-ID: a84b4c76e66710@example.org
CSeq: 314159 INVITE
Contact: <sip:alice@client.example.org:5061;transport=TLS>
Content-Type: application/sdp
Content-Length: 132

v=0
o=alice 2890844526 2890844526 IN IP4 192.0.2.1
s=-
c=IN IP4 192.0.2.1
t=0 0
m=audio 49170 RTP/AVP 0
a=rtpmap:0 PCMU/8000
```

Challenge (401 Unauthorized).

```text
SIP/2.0 401 Unauthorized
Via: SIP/2.0/TLS client.example.org:5061;branch=z9hG4bK776asdhds
Max-Forwards: 69
From: "Alice" <sip:alice@example.org>;tag=1928301774
To: <sip:bob@sip.example.net>;tag=a6c85cf
Call-ID: a84b4c76e66710@example.org
CSeq: 314159 INVITE
WWW-Authenticate: Digest realm="sip.example.net",
 algorithm=X25519-HKDF-SHA256, nonce="NQ7x0vR3VnP0aK9fW6tDHA",
 qop="auth,auth-int",
 server-pubkey="3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08"
Content-Length: 0
```

ACK for the 401: original branch, original numeric CSeq, the 401 To tag.

```text
ACK sip:bob@sip.example.net SIP/2.0
Via: SIP/2.0/TLS client.example.org:5061;branch=z9hG4bK776asdhds
Max-Forwards: 70
From: "Alice" <sip:alice@example.org>;tag=1928301774
To: <sip:bob@sip.example.net>;tag=a6c85cf
Call-ID: a84b4c76e66710@example.org
CSeq: 314159 ACK
Content-Length: 0
```

Authenticated INVITE: fresh branch, CSeq+1, no prior To tag.

```text
INVITE sip:bob@sip.example.net SIP/2.0
Via: SIP/2.0/TLS client.example.org:5061;branch=z9hG4bK887asdhds
Max-Forwards: 70
From: "Alice" <sip:alice@example.org>;tag=1928301774
To: <sip:bob@sip.example.net>
Call-ID: a84b4c76e66710@example.org
CSeq: 314160 INVITE
Contact: <sip:alice@client.example.org:5061;transport=TLS>
Authorization: Digest realm="sip.example.net",
 algorithm=X25519-HKDF-SHA256, nonce="NQ7x0vR3VnP0aK9fW6tDHA",
 uri="sip:bob@sip.example.net", qop=auth-int, nc=00000001,
 cnonce="0a1b2c3d4e5f6789", username="alice",
 client-pubkey="hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo",
 response="325656ece8c18f26b7f59c9bf44152f73e3f90b4bbc5976c6f7caea49a325416"
Content-Type: application/sdp
Content-Length: 132

v=0
o=alice 2890844526 2890844526 IN IP4 192.0.2.1
s=-
c=IN IP4 192.0.2.1
t=0 0
m=audio 49170 RTP/AVP 0
a=rtpmap:0 PCMU/8000
```

Success (200 OK): the SDP answer and a Contact.

```text
SIP/2.0 200 OK
Via: SIP/2.0/TLS client.example.org:5061;branch=z9hG4bK887asdhds
Max-Forwards: 69
From: "Alice" <sip:alice@example.org>;tag=1928301774
To: <sip:bob@sip.example.net>;tag=b7d96dg
Call-ID: a84b4c76e66710@example.org
CSeq: 314160 INVITE
Contact: <sip:bob@sip.example.net:5061;transport=TLS>
Content-Type: application/sdp
Content-Length: 130

v=0
o=bob 2890844526 2890844527 IN IP4 192.0.2.2
s=-
c=IN IP4 192.0.2.2
t=0 0
m=audio 49170 RTP/AVP 0
a=rtpmap:0 PCMU/8000
```

Dialog ACK: new branch, the 200 To tag, request-target is the 200 Contact.

```text
ACK sip:bob@sip.example.net:5061;transport=TLS SIP/2.0
Via: SIP/2.0/TLS client.example.org:5061;branch=z9hG4bK998asdhds
Max-Forwards: 70
From: "Alice" <sip:alice@example.org>;tag=1928301774
To: <sip:bob@sip.example.net>;tag=b7d96dg
Call-ID: a84b4c76e66710@example.org
CSeq: 314160 ACK
Content-Length: 0
```

### 13.2. X25519-HKDF-SHA256 Transaction (alternative: no username)

Alternatively, the UAC may omit username (qop=auth, no body). This is an alternative
Authorization value for an authenticated INVITE in a fresh transaction; it is not a
message in the transaction above.

```text
Authorization: Digest
    realm="sip.example.net",
    algorithm=X25519-HKDF-SHA256,
    nonce="NQ7x0vR3VnP0aK9fW6tDHA",
    uri="sip:bob@sip.example.net",
    qop=auth,
    nc=00000001,
    cnonce="0a1b2c3d4e5f6789",
    client-pubkey="hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo",
    response="3c23fecd23acf2db932467162d855463e7c1220bc047a648a2d07b7643f29fb4"
```

### 13.3. X25519-HMAC-SHA256 Transaction

Initial INVITE with an SDP offer and no credentials.

```text
INVITE sip:bob@sip.example.net SIP/2.0
Via: SIP/2.0/TLS client.example.org:5061;branch=z9hG4bK776asdhds
Max-Forwards: 70
From: "Alice" <sip:alice@example.org>;tag=1928301774
To: <sip:bob@sip.example.net>
Call-ID: a84b4c76e66710@example.org
CSeq: 314159 INVITE
Contact: <sip:alice@client.example.org:5061;transport=TLS>
Content-Type: application/sdp
Content-Length: 132

v=0
o=alice 2890844526 2890844526 IN IP4 192.0.2.1
s=-
c=IN IP4 192.0.2.1
t=0 0
m=audio 49170 RTP/AVP 0
a=rtpmap:0 PCMU/8000
```

Challenge (401 Unauthorized).

```text
SIP/2.0 401 Unauthorized
Via: SIP/2.0/TLS client.example.org:5061;branch=z9hG4bK776asdhds
Max-Forwards: 69
From: "Alice" <sip:alice@example.org>;tag=1928301774
To: <sip:bob@sip.example.net>;tag=a6c85cf
Call-ID: a84b4c76e66710@example.org
CSeq: 314159 INVITE
WWW-Authenticate: Digest realm="sip.example.net",
 algorithm=X25519-HMAC-SHA256, nonce="NQ7x0vR3VnP0aK9fW6tDHA",
 qop="auth,auth-int",
 server-pubkey="3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08"
Content-Length: 0
```

ACK for the 401: original branch, original numeric CSeq, the 401 To tag.

```text
ACK sip:bob@sip.example.net SIP/2.0
Via: SIP/2.0/TLS client.example.org:5061;branch=z9hG4bK776asdhds
Max-Forwards: 70
From: "Alice" <sip:alice@example.org>;tag=1928301774
To: <sip:bob@sip.example.net>;tag=a6c85cf
Call-ID: a84b4c76e66710@example.org
CSeq: 314159 ACK
Content-Length: 0
```

Authenticated INVITE: fresh branch, CSeq+1, no prior To tag.

```text
INVITE sip:bob@sip.example.net SIP/2.0
Via: SIP/2.0/TLS client.example.org:5061;branch=z9hG4bK887asdhds
Max-Forwards: 70
From: "Alice" <sip:alice@example.org>;tag=1928301774
To: <sip:bob@sip.example.net>
Call-ID: a84b4c76e66710@example.org
CSeq: 314160 INVITE
Contact: <sip:alice@client.example.org:5061;transport=TLS>
Authorization: Digest realm="sip.example.net",
 algorithm=X25519-HMAC-SHA256, nonce="NQ7x0vR3VnP0aK9fW6tDHA",
 uri="sip:bob@sip.example.net", qop=auth-int, nc=00000001,
 cnonce="0a1b2c3d4e5f6789", username="alice",
 client-pubkey="hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo",
 response="d649d456bda37bd4ae174e7c159fcba01cef6ab0c5815c9a1145b066f9ab412a"
Content-Type: application/sdp
Content-Length: 132

v=0
o=alice 2890844526 2890844526 IN IP4 192.0.2.1
s=-
c=IN IP4 192.0.2.1
t=0 0
m=audio 49170 RTP/AVP 0
a=rtpmap:0 PCMU/8000
```

Success (200 OK): the SDP answer and a Contact.

```text
SIP/2.0 200 OK
Via: SIP/2.0/TLS client.example.org:5061;branch=z9hG4bK887asdhds
Max-Forwards: 69
From: "Alice" <sip:alice@example.org>;tag=1928301774
To: <sip:bob@sip.example.net>;tag=b7d96dg
Call-ID: a84b4c76e66710@example.org
CSeq: 314160 INVITE
Contact: <sip:bob@sip.example.net:5061;transport=TLS>
Content-Type: application/sdp
Content-Length: 130

v=0
o=bob 2890844526 2890844527 IN IP4 192.0.2.2
s=-
c=IN IP4 192.0.2.2
t=0 0
m=audio 49170 RTP/AVP 0
a=rtpmap:0 PCMU/8000
```

Dialog ACK: new branch, the 200 To tag, request-target is the 200 Contact.

```text
ACK sip:bob@sip.example.net:5061;transport=TLS SIP/2.0
Via: SIP/2.0/TLS client.example.org:5061;branch=z9hG4bK998asdhds
Max-Forwards: 70
From: "Alice" <sip:alice@example.org>;tag=1928301774
To: <sip:bob@sip.example.net>;tag=b7d96dg
Call-ID: a84b4c76e66710@example.org
CSeq: 314160 ACK
Content-Length: 0
```

### 13.4. X25519-HMAC-SHA256 Transaction (alternative: no username)

Alternatively, the UAC may omit username (qop=auth, no body). This is an alternative
Authorization value for an authenticated INVITE in a fresh transaction; it is not a
message in the transaction above.

```text
Authorization: Digest
    realm="sip.example.net",
    algorithm=X25519-HMAC-SHA256,
    nonce="NQ7x0vR3VnP0aK9fW6tDHA",
    uri="sip:bob@sip.example.net",
    qop=auth,
    nc=00000001,
    cnonce="0a1b2c3d4e5f6789",
    client-pubkey="hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo",
    response="11b04499c4b2be6d464fa4e455860b289991a0bff53d3207e1be7f90f9b3154d"
```

### 13.5. R25519-SCHNORR-SHA256 Transaction

Initial INVITE carrying the pre-challenge client-challenge (SDP offer).

```text
INVITE sip:bob@sip.example.net SIP/2.0
Via: SIP/2.0/TLS client.example.org:5061;branch=z9hG4bK776asdhds
Max-Forwards: 70
From: "Alice" <sip:alice@example.org>;tag=1928301774
To: <sip:bob@sip.example.net>
Call-ID: a84b4c76e66710@example.org
CSeq: 314159 INVITE
Contact: <sip:alice@client.example.org:5061;transport=TLS>
Authorization: Digest algorithm=R25519-SCHNORR-SHA256,
 client-challenge="AAECAwQFBgcICQoLDA0ODxAREhMUFRYX"
Content-Type: application/sdp
Content-Length: 132

v=0
o=alice 2890844526 2890844526 IN IP4 192.0.2.1
s=-
c=IN IP4 192.0.2.1
t=0 0
m=audio 49170 RTP/AVP 0
a=rtpmap:0 PCMU/8000
```

Challenge (401 Unauthorized).

```text
SIP/2.0 401 Unauthorized
Via: SIP/2.0/TLS client.example.org:5061;branch=z9hG4bK776asdhds
Max-Forwards: 69
From: "Alice" <sip:alice@example.org>;tag=1928301774
To: <sip:bob@sip.example.net>;tag=a6c85cf
Call-ID: a84b4c76e66710@example.org
CSeq: 314159 INVITE
WWW-Authenticate: Digest realm="sip.example.net",
 algorithm=R25519-SCHNORR-SHA256, nonce="NQ7x0vR3VnP0aK9fW6tDHA",
 qop="auth,auth-int",
 server-pubkey="XFWRz1KXFZAyD36fbaM8_5-j_qetB5CW9NNuppFIfzY",
 server-response="RPU1IJJuyB-9Wjh4Rb6334WpaiTs4Yc4vc-mp4IqF21txYIewsJEFO4EElmhsWlI1bAOoJaxGOM67luSytizAA"
Content-Length: 0
```

ACK for the 401: original branch, original numeric CSeq, the 401 To tag.

```text
ACK sip:bob@sip.example.net SIP/2.0
Via: SIP/2.0/TLS client.example.org:5061;branch=z9hG4bK776asdhds
Max-Forwards: 70
From: "Alice" <sip:alice@example.org>;tag=1928301774
To: <sip:bob@sip.example.net>;tag=a6c85cf
Call-ID: a84b4c76e66710@example.org
CSeq: 314159 ACK
Content-Length: 0
```

Authenticated INVITE: fresh branch, CSeq+1, no prior To tag.

```text
INVITE sip:bob@sip.example.net SIP/2.0
Via: SIP/2.0/TLS client.example.org:5061;branch=z9hG4bK887asdhds
Max-Forwards: 70
From: "Alice" <sip:alice@example.org>;tag=1928301774
To: <sip:bob@sip.example.net>
Call-ID: a84b4c76e66710@example.org
CSeq: 314160 INVITE
Contact: <sip:alice@client.example.org:5061;transport=TLS>
Authorization: Digest realm="sip.example.net",
 algorithm=R25519-SCHNORR-SHA256, nonce="NQ7x0vR3VnP0aK9fW6tDHA",
 uri="sip:bob@sip.example.net", qop=auth-int, nc=00000001,
 cnonce="0a1b2c3d4e5f6789", username="alice",
 client-pubkey="rE3pcgyWQnlrOJeziWeDffoAfdadGa2UsBjLkqfU5T4",
 response="TPG53tqT65_VFfzJkmKu0TaLSPJKJ6_SmE2o_nuyNB-GjDxsRSBlpUATJe9F7gzUiDODONmR338KdQ9ObiQ4BQ"
Content-Type: application/sdp
Content-Length: 132

v=0
o=alice 2890844526 2890844526 IN IP4 192.0.2.1
s=-
c=IN IP4 192.0.2.1
t=0 0
m=audio 49170 RTP/AVP 0
a=rtpmap:0 PCMU/8000
```

Success (200 OK): the SDP answer and a Contact.

```text
SIP/2.0 200 OK
Via: SIP/2.0/TLS client.example.org:5061;branch=z9hG4bK887asdhds
Max-Forwards: 69
From: "Alice" <sip:alice@example.org>;tag=1928301774
To: <sip:bob@sip.example.net>;tag=b7d96dg
Call-ID: a84b4c76e66710@example.org
CSeq: 314160 INVITE
Contact: <sip:bob@sip.example.net:5061;transport=TLS>
Content-Type: application/sdp
Content-Length: 130

v=0
o=bob 2890844526 2890844527 IN IP4 192.0.2.2
s=-
c=IN IP4 192.0.2.2
t=0 0
m=audio 49170 RTP/AVP 0
a=rtpmap:0 PCMU/8000
```

Dialog ACK: new branch, the 200 To tag, request-target is the 200 Contact.

```text
ACK sip:bob@sip.example.net:5061;transport=TLS SIP/2.0
Via: SIP/2.0/TLS client.example.org:5061;branch=z9hG4bK998asdhds
Max-Forwards: 70
From: "Alice" <sip:alice@example.org>;tag=1928301774
To: <sip:bob@sip.example.net>;tag=b7d96dg
Call-ID: a84b4c76e66710@example.org
CSeq: 314160 ACK
Content-Length: 0
```

### 13.6. R25519-SCHNORR-SHA256 Transaction (alternative: no username)

Alternatively, the UAC may omit username (qop=auth, no body). This is an alternative
Authorization value for an authenticated INVITE in a fresh transaction; it is not a
message in the transaction above.

```text
Authorization: Digest
    realm="sip.example.net",
    algorithm=R25519-SCHNORR-SHA256,
    nonce="NQ7x0vR3VnP0aK9fW6tDHA",
    uri="sip:bob@sip.example.net",
    qop=auth,
    nc=00000001,
    cnonce="0a1b2c3d4e5f6789",
    client-pubkey="rE3pcgyWQnlrOJeziWeDffoAfdadGa2UsBjLkqfU5T4",
    response="qlLgAN8uFvVfsQMvwzvEJ0La1r1aj8C-AWdDbFlIUB9A5xgVHBHVSjRtkfqwq60J0VnV1kg0d2QEhM5SJhPIAA"
```

## 14. IANA Considerations

This document requests registration of the following Digest algorithm tokens in the
applicable Digest algorithm registry:

- `X25519-HKDF-SHA256`
- `X25519-HMAC-SHA256`
- `R25519-SCHNORR-SHA256`

The following Digest authentication parameters are also defined by this document:
`server-pubkey`, `client-pubkey`, `client-challenge`, and `server-response`.

## 15. Implementation Notes

The SIP25519 project repository [SIP25519] contains the draft source, machine-readable
test vectors, and scripts for reproducing the examples.

A development implementation in the Sippy B2BUA [SIPPY] handles the SIP Digest exchanges
and uses py-eddsa v1.0.0 [PY-EDDSA] for X25519 and ristretto255 Schnorr operations. The
test vectors have been checked against this implementation. This establishes consistency
with the vectors, not interoperability between independent SIP implementations.

Implementations **SHOULD** use well-reviewed cryptographic libraries for X25519,
HKDF-SHA256, HMAC-SHA256, SHA-256, and ristretto255. Implementations **SHOULD** avoid
accepting algorithm aliases.

Implementations **SHOULD** domain-separate every proof or MAC input exactly as
specified.

Implementations **SHOULD** log authentication failures without logging private keys,
shared secrets, raw proof scalars, derived keys, or complete authentication transcripts.

Implementations **SHOULD** treat `server-pubkey` and `client-pubkey` as identity-bearing
material and apply local authorization policy before accepting a request.

Provision client and server keys independently. Deliver public keys over an
authenticated provisioning channel. A trust record associates a client public key with
its authorized identity in a realm; a pin associates a server public key with the
expected authentication domain. Do not choose that domain solely on the basis of an
untrusted challenge. Generate separate private keys for X25519 and ristretto255. Never
use private keys or signing nonces from published test vectors.

For rotation, provision the new public key alongside the old key at the verifying peers
before switching the signer or key-agreement peer to its new private key. Remove the old
trust entry or pin once migration is complete. Revocation must take effect on cached
authentication decisions as well as new requests. Nonce formats, expiry times, cache
data structures, and private-key storage formats are local choices; none is transmitted
as a provisioning format by this protocol.

Implementations need to account for generic Digest parsers that assume `username` is
always present. Implementations of this specification **MUST** support the absence of
`username` for the algorithms defined here.

## 16. Security Considerations

This mechanism prevents impersonation only when both sides have securely provisioned
peer public keys, bind those keys to the applicable realm and authorization identity,
and enforce the replay protections required by this document. X25519 by itself is not
authentication. Authentication is achieved only by deriving a secret from a trusted peer
public key and proving possession of the corresponding private key through the Digest
`response`.

For `X25519-HKDF-SHA256` and `X25519-HMAC-SHA256`, the UAC trusts the UAS X25519 public
key and the UAS trusts the UAC X25519 public key. For `R25519-SCHNORR-SHA256`, the UAS
trusts the UAC ristretto255 public key, and the UAC trusts the UAS ristretto255 public
key before answering the challenge. Matching a pinned static key does not prove that the
sender of this particular challenge holds its private key. Neither X25519 algorithm
includes a fresh server possession proof in the challenge. The `server-response`
parameter provides authenticated server challenges when required by local policy.

The ristretto255 Schnorr algorithm authenticates the UAC by proving knowledge of the
private scalar corresponding to `client-pubkey`, bound to the SIP Digest transcript. The
`server-response` parameter authenticates the server challenge by proving knowledge of
the private scalar corresponding to `server-pubkey`, bound to a UAC-generated
`client-challenge`.

Nonce freshness, nonce-count validation, client nonce validation, and replay-cache
enforcement are part of the security of this mechanism. An implementation that accepts
replayed Digest responses can authenticate a stale request even when the cryptographic
proof or MAC is otherwise valid.

These algorithms authenticate SIP Digest exchanges and, when `qop=auth-int` is used,
provide integrity protection for the authenticated SIP entity body. They do not
establish a confidential transport channel, protect SIP metadata, or provide media
security. Deployments requiring confidential signaling, SIP metadata protection,
transport-layer peer authentication, or media security **SHOULD** use SIP over TLS and
appropriate media-security mechanisms.

Compromise of a provisioned private key enables impersonation for the identities and
realms authorized for the corresponding public key. Deployments need operational
procedures for protecting, rotating, and revoking keys according to local policy.

Schnorr nonces **MUST** be generated with high-quality randomness or by a deterministic
nonce generation construction with equivalent security. Reusing a Schnorr nonce with the
same private scalar can reveal the private scalar.

Implementations **MUST** use constant-time comparison when checking MAC or hash
responses and **SHOULD** use constant-time scalar and group operations where provided by
the cryptographic library.

## Normative References

- **[RFC2104]** H. Krawczyk, M. Bellare, and R. Canetti, "HMAC: Keyed-Hashing for
  Message Authentication", RFC 2104, DOI 10.17487/RFC2104, February 1997,
  <https://www.rfc-editor.org/info/rfc2104>.
- **[RFC2119]** S. Bradner, "Key words for use in RFCs to Indicate Requirement Levels",
  RFC 2119, DOI 10.17487/RFC2119, March 1997, <https://www.rfc-editor.org/info/rfc2119>.
- **[RFC3261]** J. Rosenberg, H. Schulzrinne, G. Camarillo, A. Johnston, J. Peterson, R.
  Sparks, M. Handley, and E. Schooler, "SIP: Session Initiation Protocol", RFC 3261, DOI
  10.17487/RFC3261, July 2002, <https://www.rfc-editor.org/info/rfc3261>.
- **[RFC4648]** S. Josefsson, "The Base16, Base32, and Base64 Data Encodings", RFC 4648,
  DOI 10.17487/RFC4648, October 2006, <https://www.rfc-editor.org/info/rfc4648>.
- **[RFC5234]** D. Crocker and P. Overell, "Augmented BNF for Syntax Specifications:
  ABNF", RFC 5234, DOI 10.17487/RFC5234, January 2008,
  <https://www.rfc-editor.org/info/rfc5234>.
- **[RFC5869]** H. Krawczyk and P. Eronen, "HMAC-based Extract-and-Expand Key Derivation
  Function (HKDF)", RFC 5869, DOI 10.17487/RFC5869, May 2010,
  <https://www.rfc-editor.org/info/rfc5869>.
- **[RFC6234]** D. Eastlake 3rd and T. Hansen, "US Secure Hash Algorithms (SHA and
  SHA-based HMAC and HKDF)", RFC 6234, DOI 10.17487/RFC6234, May 2011,
  <https://www.rfc-editor.org/info/rfc6234>.
- **[RFC7748]** A. Langley, M. Hamburg, and S. Turner, "Elliptic Curves for Security",
  RFC 7748, DOI 10.17487/RFC7748, January 2016,
  <https://www.rfc-editor.org/info/rfc7748>.
- **[RFC8174]** B. Leiba, "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words",
  RFC 8174, DOI 10.17487/RFC8174, May 2017, <https://www.rfc-editor.org/info/rfc8174>.
- **[RFC8760]** R. Shekh-Yusef, "The Session Initiation Protocol (SIP) Digest Access
  Authentication Scheme", RFC 8760, DOI 10.17487/RFC8760, March 2020,
  <https://www.rfc-editor.org/info/rfc8760>.
- **[RFC9496]** H. de Valence, J. Grigg, M. Hamburg, I. Lovecruft, G. Tankersley, and F.
  Valsorda, "The ristretto255 and decaf448 Groups", RFC 9496, DOI 10.17487/RFC9496,
  December 2023, <https://www.rfc-editor.org/info/rfc9496>.

## Informative References

- **[SIP25519]** "SIP25519 draft source and test vectors",
  <https://github.com/sippy/sip25519>.
- **[SIPPY]** "Sippy B2BUA", <https://github.com/sippy/b2bua>.
- **[PY-EDDSA]** Maksym Sobolyev, "py-eddsa, version 1.0.0",
  <https://github.com/sobomax/py-eddsa/tree/v1.0.0>.
