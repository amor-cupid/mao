# mao (MVP skeleton)

One iOS VPN app, four node protocols: tsubasa, Hysteria2, AnyTLS,
VLESS+Reality. Two engines (yamabiko core, sing-box libbox) bound into a
single Go framework, mutually exclusive per tunnel session. Unsigned IPA
for TrollStore (iOS 16.0-16.6.1), built by GitHub Actions macOS.

See ../PLAN.md for architecture, evidence, milestones and risks.

Layout:
- core/ — Go core: link parsing, config generation, engine entry points
- App/ — SwiftUI app (paste links, pick node, toggle)
- Tunnel/ — packet tunnel extension (dual-engine provider + libbox platform)
- Shared/ — app/extension agreement
- project.yml — XcodeGen project description
- pack.sh — TrollStore entitlement packing (ldid)
- .github/workflows/build-ipa.yml — CI: Go tests + unsigned IPA

Local check (Linux/macOS, no Xcode needed):
  go vet ./core/ && go test ./core/ -v   # needs yamabiko module fetched
  GOOS=ios GOARCH=arm64 CGO_ENABLED=0 go build ./core/

Licenses: yamabiko/tsubasa PolyForm Noncommercial 1.0.0; sing-box
GPL-3.0. Personal/noncommercial use; do not distribute closed-source.
Never commit real node links (they carry credentials).
