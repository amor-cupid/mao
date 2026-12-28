module maovpn

go 1.27.5

// sing-box is deliberately NOT required here: core/singbox.go is behind
// the withsingbox build tag, and CI adds the pinned version before
// gomobile bind (go get github.com/sagernet/sing-box@v1.12.7) so local
// builds/tests stay light and never resolve the sing-box graph.
require github.com/AFK-in-RL/yamabiko v0.0.0-20261227140037-fff674cf77cf

require (
	github.com/AFK-in-RL/tsubasa v1.313.6-0.20261227080004-14fe23b6c97e // indirect
	github.com/google/btree v1.1.3 // indirect
	github.com/sagernet/gvisor v0.0.0-20250811.0-sing-box-mod.1 // indirect
	golang.org/x/crypto v0.58.0 // indirect
	golang.org/x/net v0.60.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/time v0.16.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

// sing-box v1.12.7 pins an older sagernet/gvisor pseudo-version whose
// prerelease segment compares HIGHER than tsubasa's newer
// v0.0.0-20250811.0-sing-box-mod.1, so MVS picks the old one and
// tsubasa's netstack (udp.NewForwarder handler returning bool) fails
// to compile. Force the version tsubasa was built against.
replace github.com/sagernet/gvisor => github.com/sagernet/gvisor v0.0.0-20250811.0-sing-box-mod.1
