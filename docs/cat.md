# Common Access Tokens (step 1 built: not yet on requests)

A Common Access Token (CAT, CTA-5007-B) says what its bearer may ask for:
until when, which URLs, from which networks. An issuer signs it, and a
cache that has the issuer's key enforces it. It does what
[signed URLs](url-sig.md) do, with more to say, public keys, and a format
other caches take too. The document is the CTA's; this page cites its
sections (§) and does not repeat them.

A token is a CBOR Web Token (RFC 8392): claims in a CBOR map (RFC 8949),
signed as COSE (RFC 9052), in base64url.

## Configuration

A rule's `cat` names a file, ZON or JSON, as `url_sig` does:

```zig
.{
    .issuers = .{
        .{
            .iss = "https://portal.example.com",
            .keys = .{
                .{ .kid = "2026-12", .alg = .es256, .public_key_file = "conf/portal.pem" },
                .{ .kid = "shared", .alg = .hs256, .secret_file = "conf/portal.secret" },
            },
        },
    },
    .audience = .{"cdn.example.com"},
    .asn_db = "GeoLite2-ASN.mmdb", // for tokens that name AS numbers
}
```

The file is a rule's, so its keys are tied to what the rule serves, as
§4.10.2 requires: a key for one customer opens nothing of another's.

## What is decided

- **The key decides the algorithm**, never the token. `alg` in a token
  must be its key's, or be left out. An HMAC made with a public key's
  bytes is then no signature.
- **ES256 (P-256), PS256 (RSA of 2048 bits or more) and HMAC 256/256**,
  the three §4.3.1.1.1 requires. Encrypted tokens are refused, as it
  allows. So is an `es256` key on another curve, such as the one the
  document's own examples use (secp256k1).
- **Nothing in a token is looked at before its signature is good**, but
  for its COSE headers (which key to try).
- **CBOR that is not deterministic is refused** (§4.5 allows it), as are
  duplicate keys, improper tags, and nesting deeper than 16.
- **Regular expressions** (`catu`, `cath`) are POSIX extended ones. glibc's
  have no limit on their time, so they run in PCRE2, with the limits
  rules files have. A pattern that PCRE2 would read otherwise is
  translated, or refused where POSIX leaves it undefined. One difference
  stays: where a pattern can match in several ways, POSIX's groups have
  the longest match and PCRE2's the first alternative. Whether it matches
  is the same; a token that also names its groups' text can differ. A
  pattern that reaches a limit, a subject over 4 KiB, more than 9 groups
  or 16 patterns in a token refuse it.
- **URLs are normalized before they are matched** (§4.6.10), and one with
  dot segments is refused: the parent is asked for the URL as it came, so
  what is matched must be what is fetched.
- **`catnip` networks** are matched with the connection's address, and AS
  numbers with a MaxMind ASN database if the file names one. An address
  or a network smaller than a /24 or /56 makes a token invalid, since it
  is not encrypted (§4.6.9).
- **Claims burrow does not support are ignored**, as §4.3.1.5 requires.
  They will be logged (step 2): a portal that sends `geohash` should know
  it does nothing here.
- **A token is cut from the URL before the cache key is made**, and taken
  out of what the parent is sent: clients share one stored response.
- **Responses to requests with a token say `Cache-Control: private`**
  (§4.3.1.5.1). burrow still stores them itself: it checks every token.

## Steps

1. **The token itself** (built: src/cat.zig, src/cat/), without HTTP: a CBOR reader, COSE signatures, the
   key file, and the claims `iss`, `aud`, `exp`, `nbf`, `cti`, `catv`,
   `catnip`, `catu`, `catm`, `cath`, `sub`, `iat`. Unit tests, against
   RFC 8392's examples and tokens signed by other software. A token with
   `cnf` is refused until step 3.
2. **On requests**: `.cat` in a rule; tokens in the
   `CTA-Common-Access-Token` field, in the query and in the path
   (`CAT=`), cookies if configured; 401; the access log; `private`;
   `burrow -sign-cat` to make tokens; an end-to-end check. And
   `catgeoiso3166` (countries): optional, but ignored it would open
   everywhere what an issuer meant for one country, and burrow reads the
   database already.
3. **DPoP** (`cnf`, `catdpop`; RFC 9449): a token bound to a key its client
   must prove it has. Required by the document. `Authorization` too.
4. **Cost**: measure a hit with a token beside one without. A signature
   check is tens of microseconds, many times a memory hit. If it shows,
   keep the tokens already checked, by their hash, until they expire.
5. **Optional claims**, if an issuer sends them: `catif` (where a refused
   client is sent), `catr` (renewal), the other geographic ones,
   `catalpn`, `catreplay`.

With steps 1 to 3, burrow does all the document requires of a recipient.
