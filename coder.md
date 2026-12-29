https://github.com/coder/coder

## Finding 1: SSRF guard bypass in MCP OAuth2 discovery via NAT64/6to4/Teredo IPv6 encodings of forbidden addresses

## Disclosure

 - 29 Aug 2026 - reported through a GitHub private security advisory https://github.com/coder/coder/security/advisories/GHSA-f625-c2fx-7r8f
 - 30 Aug 2026 - the affected file `coderd/mcp_ssrf.go` was removed on `main` in commit [d6b67e8](https://github.com/coder/coder/commit/d6b67e8e31) (#28242), which moved MCP traffic to the `coder/safedial` guard; that guard handles the NAT64 well-known prefix, 6to4 and Teredo
 - 17 Oct 2026 - followed up by email to the security team
 - 18 Dec 2026 - followed up by email again
 - 29 Dec 2026 - disclosed, no response to the advisory

<img width="1127" height="427" alt="image" src="https://github.com/user-attachments/assets/458f3eaf-9ad0-4907-84b4-fc45c120804a" />

### Version

`main` at commit `8bf271c5030fdc0cd06ab1d3c0f5714712a1c8d5` (2026-08-28). The code was never part of a tagged release.

## Summary

`isBlockedMCPDiscoveryAddr()` in `coderd/mcp_ssrf.go`, the SSRF guard that gates every URL fetched during MCP OAuth2 discovery and Dynamic Client Registration (the MCP server URL and any endpoints or redirects it advertises, all attacker-influenced per the function's own doc comment citing pentest finding CDM-02-002), blocks carrier-grade NAT, benchmarking, documentation, discard-only, and the NAT64 *local-use* prefix (`64:ff9b:1::/48`) as extra special-use ranges beyond the stdlib classification methods. It has no handling at all for the NAT64 *well-known* translation prefix (`64:ff9b::/96`), 6to4 (`2002::/16`), or Teredo (`2001:0000::/32`), all of which can embed or otherwise represent a forbidden address (including the cloud instance-metadata endpoint, `169.254.169.254`) while passing every existing check unblocked.

## Details

`coderd/mcp_ssrf.go`:

```go
var mcpDiscoveryExtraBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("64:ff9b:1::/48"), // RFC 8215 IPv4/IPv6 translation.
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:2::/48"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func isBlockedMCPDiscoveryAddr(addr netip.Addr, allowed []netip.Prefix) bool {
	addr = addr.Unmap()
	for _, prefix := range allowed {
		if prefix.Contains(addr) {
			return false
		}
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() {
		return true
	}
	for _, prefix := range mcpDiscoveryExtraBlockedPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}
```

`64:ff9b:1::/48` (NAT64 *local-use*, RFC 8215) is blocked, but `64:ff9b::/96` (NAT64 *well-known*, RFC 6052) is a separate prefix and is not in the list at all. A NAT64 well-known address embeds an IPv4 address in its low 32 bits (`64:ff9b::a9fe:a9fe` = `169.254.169.254`); since the prefix itself is `IsGlobalUnicast`-shaped and matches none of the stdlib checks or the extra list, it passes through unblocked regardless of what it embeds.

6to4 (`2002::/16`, RFC 3056) is entirely unhandled: it embeds an IPv4 address in bits 16-47 (`2002:a9fe:a9fe::` = `169.254.169.254`) and, like NAT64 well-known, matches nothing in the current guard.

Teredo (`2001:0000::/32`, RFC 4380) is also entirely unhandled: it is a NAT-traversal encoding, not a legitimate address for a public discovery target, and matches nothing in the current guard either.

`newMCPDiscoveryHTTPClient()`'s `DialContext` calls `isBlockedMCPDiscoveryAddr()` on every DNS-resolved address before dialing, so this is the sole IP-level gate on the discovery/DCR fetch path; a hostile MCP server whose OAuth2 discovery document, or a redirect it issues, resolves to one of these addresses reaches it despite the guard.

The existing test file (`coderd/mcp_ssrf_internal_test.go`, `TestIsBlockedMCPDiscoveryAddr`) has an explicit case for the NAT64 local-use prefix but no case for NAT64 well-known, 6to4, or Teredo, consistent with those three being a straightforward omission of the dimension rather than an intentional decision.

## Impact

A hostile or compromised MCP server can advertise an OAuth2 discovery document, or issue a redirect, that resolves to a NAT64-well-known, 6to4, or Teredo-encoded internal or cloud-metadata address, and coderd's discovery/DCR client will fetch it despite the SSRF guard specifically built to prevent this class of pivot (per the function's own doc comment citing CDM-02-002). A successful fetch against the cloud metadata endpoint can disclose the host's IAM credentials.

## Suggested fix

NAT64 well-known and 6to4 addresses now have their embedded IPv4 address extracted and re-checked against the same classification recursively (mirroring how IPv4-mapped addresses are already unwrapped via `Unmap()`); Teredo is blocked outright as a whole prefix, consistent with how the NAT64 local-use prefix is already handled, since it is a NAT-traversal encoding never meant to host a legitimate discovery target. Checked against the unmodified `coderd` package: regression cases added in `TestIsBlockedMCPDiscoveryAddr` fail before the fix and pass after it, and the existing `TestMCPDiscoveryHTTPClientSSRF` dial-level suite remains green.

## CWE

CWE-918: Server-Side Request Forgery (SSRF)

## CVSS

CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:N/A:N, 6.3 Medium
