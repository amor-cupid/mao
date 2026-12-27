module maovpn

go 1.27.5

// sing-box is deliberately NOT required here: core/singbox.go is behind
// the withsingbox build tag, and CI adds the pinned version before
// gomobile bind (go get github.com/sagernet/sing-box@v1.12.7) so local
// builds/tests stay light and never resolve the sing-box graph.
require github.com/AFK-in-RL/yamabiko v0.0.0-20261227140037-fff674cf77cf
