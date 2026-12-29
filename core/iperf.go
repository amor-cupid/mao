package core

// Real iperf3 protocol (TCP, single stream) client and local
// server, so the tool page talks to actual `iperf3 -s`
// servers and other iperf3 clients can test against the phone.
//
// Protocol summary (iperf3 src/iperf_api.h states):
//   control conn: client sends 37-byte cookie, server replies
//   PARAM_EXCHANGE(9), client sends length-prefixed JSON
//   params, server sends CREATE_STREAMS(10), client opens data
//   conn(s) with the same cookie, server sends TEST_START(1)
//   then TEST_RUNNING(2), bulk transfer, client sends
//   TEST_END(4), server sends EXCHANGE_RESULTS(13), both send
//   length-prefixed JSON stats, server sends
//   DISPLAY_RESULTS(14), client sends IPERF_DONE(16).

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	iperfTestStart       = 1
	iperfTestRunning     = 2
	iperfTestEnd         = 4
	iperfParamExchange   = 9
	iperfCreateStreams   = 10
	iperfExchangeResults = 13
	iperfDisplayResults  = 14
	iperfDone            = 16
	iperfAccessDenied    = -1
	iperfServerError     = -2
)

func iperfCookie() string {
	buf := make([]byte, 18)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf) + "\x00" // 37 bytes with NUL
}

func iperfWriteState(c net.Conn, state int8) error {
	_, err := c.Write([]byte{byte(state)})
	return err
}

func iperfReadState(c net.Conn) (int8, error) {
	buf := make([]byte, 1)
	if _, err := io.ReadFull(c, buf); err != nil {
		return 0, err
	}
	return int8(buf[0]), nil
}

func iperfWriteJSON(c net.Conn, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if _, err := c.Write(hdr[:]); err != nil {
		return err
	}
	_, err = c.Write(data)
	return err
}

func iperfReadJSON(c net.Conn) (map[string]any, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > 1<<20 {
		return nil, fmt.Errorf("iperf3 json too large: %d", n)
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(c, data); err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	return doc, nil
}

func iperfExpect(c net.Conn, want int8) error {
	got, err := iperfReadState(c)
	if err != nil {
		return err
	}
	if got == iperfAccessDenied {
		return fmt.Errorf("iperf3 server busy (access denied)")
	}
	if got == iperfServerError {
		return fmt.Errorf("iperf3 server error")
	}
	if got != want {
		return fmt.Errorf("iperf3 unexpected state %d, want %d", got, want)
	}
	return nil
}

// transfer moves bulk data for seconds; send=true writes,
// otherwise reads until deadline or peer close.
func iperfTransfer(c net.Conn, send bool, seconds int) (int64, time.Duration, error) {
	start := time.Now()
	deadline := start.Add(time.Duration(seconds) * time.Second)
	_ = c.SetDeadline(deadline)
	var total int64
	buf := make([]byte, 131072)
	if send {
		for time.Now().Before(deadline) {
			n, err := c.Write(buf)
			total += int64(n)
			if err != nil {
				break
			}
		}
	} else {
		for time.Now().Before(deadline) {
			n, err := c.Read(buf)
			total += int64(n)
			if err != nil {
				break
			}
		}
	}
	_ = c.SetDeadline(time.Time{})
	return total, time.Since(start), nil
}

func iperfStatsJSON(bytes int64, elapsed time.Duration, sender bool) map[string]any {
	secs := elapsed.Seconds()
	if secs <= 0 {
		secs = 0.001
	}
	return map[string]any{
		"cpu_util_total": 0, "cpu_util_user": 0, "cpu_util_system": 0,
		"sender_has_retransmits": 0,
		"streams": []map[string]any{{
			"id": 1, "bytes": bytes, "retransmits": 0,
			"jitter": 0, "errors": 0, "packets": 0,
			"start_time": 0, "end_time": secs,
		}},
	}
}

// IperfClient runs one iperf3 TCP test against host:port.
// reverse=true asks the server to send (download). Returns a
// human-readable result; traffic goes through the tunnel when
// connected, so it measures the node path.
func IperfClient(host string, port, seconds int, reverse bool) (string, error) {
	if seconds < 1 {
		seconds = 5
	}
	if seconds > 60 {
		seconds = 60
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := net.Dialer{Timeout: 10 * time.Second}
	ctrl, err := dialer.Dial("tcp", addr)
	if err != nil {
		return "", fmt.Errorf("connect %s: %w", addr, err)
	}
	defer ctrl.Close()
	_ = ctrl.SetDeadline(time.Now().Add(time.Duration(seconds+30) * time.Second))
	cookie := iperfCookie()
	if _, err := ctrl.Write([]byte(cookie)); err != nil {
		return "", err
	}
	if err := iperfExpect(ctrl, iperfParamExchange); err != nil {
		return "", err
	}
	params := map[string]any{
		"tcp": true, "omit": 0, "time": seconds, "parallel": 1,
		"len": 131072, "bandwidth": 0, "pacing_timer": 1000,
		"client_version": "mao-iperf3",
	}
	if reverse {
		params["reverse"] = true
	}
	if err := iperfWriteJSON(ctrl, params); err != nil {
		return "", err
	}
	if err := iperfExpect(ctrl, iperfCreateStreams); err != nil {
		return "", err
	}
	data, err := dialer.Dial("tcp", addr)
	if err != nil {
		return "", fmt.Errorf("data connect: %w", err)
	}
	defer data.Close()
	if _, err := data.Write([]byte(cookie)); err != nil {
		return "", err
	}
	if err := iperfExpect(ctrl, iperfTestStart); err != nil {
		return "", err
	}
	if err := iperfExpect(ctrl, iperfTestRunning); err != nil {
		return "", err
	}
	bytes, elapsed, _ := iperfTransfer(data, !reverse, seconds)
	_ = iperfWriteState(ctrl, iperfTestEnd)
	_ = data.Close()
	if err := iperfExpect(ctrl, iperfExchangeResults); err != nil {
		return "", err
	}
	if err := iperfWriteJSON(ctrl, iperfStatsJSON(bytes, elapsed, !reverse)); err != nil {
		return "", err
	}
	serverStats, _ := iperfReadJSON(ctrl)
	_ = iperfExpect(ctrl, iperfDisplayResults)
	_ = iperfWriteState(ctrl, iperfDone)

	secs := elapsed.Seconds()
	mbps := float64(bytes) * 8 / secs / 1e6
	dir := "上行（发送）"
	if reverse {
		dir = "下行（接收）"
	}
	out := fmt.Sprintf("%s %s\n传输 %s，用时 %.1f 秒\n吞吐 %.1f Mbps",
		dir, addr, formatBytes(bytes), secs, mbps)
	if streams, ok := serverStats["streams"].([]any); ok && len(streams) > 0 {
		if first, ok := streams[0].(map[string]any); ok {
			if sb, ok := first["bytes"].(float64); ok {
				out += fmt.Sprintf("\n服务端统计 %s", formatBytes(int64(sb)))
			}
		}
	}
	return out, nil
}

func formatBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.2f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

// Local iperf3 server: one test at a time, loops until stopped.

var (
	iperfServerMu     sync.Mutex
	iperfServerLn     net.Listener
	iperfServerStatus = "未启动"
)

// IperfServerStart starts listening on port (all interfaces).
func IperfServerStart(port int) (string, error) {
	iperfServerMu.Lock()
	defer iperfServerMu.Unlock()
	if iperfServerLn != nil {
		return iperfServerStatus, nil
	}
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(port))
	if err != nil {
		return "", err
	}
	iperfServerLn = ln
	iperfServerStatus = fmt.Sprintf("监听中 :%d，等待客户端", port)
	go iperfServeLoop(ln)
	return iperfServerStatus, nil
}

// IperfServerStop stops the local server.
func IperfServerStop() string {
	iperfServerMu.Lock()
	defer iperfServerMu.Unlock()
	if iperfServerLn != nil {
		_ = iperfServerLn.Close()
		iperfServerLn = nil
	}
	iperfServerStatus = "已停止"
	return iperfServerStatus
}

// IperfServerStatus reports listener state and last result.
func IperfServerStatus() string {
	iperfServerMu.Lock()
	defer iperfServerMu.Unlock()
	return iperfServerStatus
}

func iperfSetStatus(s string) {
	iperfServerMu.Lock()
	iperfServerStatus = s
	iperfServerMu.Unlock()
}

func iperfServeLoop(ln net.Listener) {
	for {
		ctrl, err := ln.Accept()
		if err != nil {
			return
		}
		iperfServeOne(ln, ctrl)
	}
}

func iperfServeOne(ln net.Listener, ctrl net.Conn) {
	defer ctrl.Close()
	_ = ctrl.SetDeadline(time.Now().Add(90 * time.Second))
	cookie := make([]byte, 37)
	if _, err := io.ReadFull(ctrl, cookie); err != nil {
		return
	}
	iperfSetStatus("客户端已连接，交换参数…")
	if err := iperfWriteState(ctrl, iperfParamExchange); err != nil {
		return
	}
	params, err := iperfReadJSON(ctrl)
	if err != nil {
		iperfSetStatus("参数交换失败: " + err.Error())
		return
	}
	seconds := 5
	if v, ok := params["time"].(float64); ok && v > 0 && v <= 60 {
		seconds = int(v)
	}
	_, reverse := params["reverse"]
	if err := iperfWriteState(ctrl, iperfCreateStreams); err != nil {
		return
	}
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(15 * time.Second))
	data, err := ln.Accept()
	_ = ln.(*net.TCPListener).SetDeadline(time.Time{})
	if err != nil {
		iperfSetStatus("等待数据连接失败")
		return
	}
	defer data.Close()
	dataCookie := make([]byte, 37)
	if _, err := io.ReadFull(data, dataCookie); err != nil {
		return
	}
	if err := iperfWriteState(ctrl, iperfTestStart); err != nil {
		return
	}
	if err := iperfWriteState(ctrl, iperfTestRunning); err != nil {
		return
	}
	iperfSetStatus("测试中…")
	bytes, elapsed, _ := iperfTransfer(data, reverse, seconds)
	// Client signals TEST_END on control; read with short deadline.
	_ = ctrl.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, _ = iperfReadState(ctrl)
	_ = ctrl.SetReadDeadline(time.Time{})
	if err := iperfWriteState(ctrl, iperfExchangeResults); err != nil {
		return
	}
	_, _ = iperfReadJSON(ctrl)
	if err := iperfWriteJSON(ctrl, iperfStatsJSON(bytes, elapsed, reverse)); err != nil {
		return
	}
	mbps := float64(bytes) * 8 / elapsed.Seconds() / 1e6
	dir := "接收"
	if reverse {
		dir = "发送"
	}
	// Set final status before DISPLAY_RESULTS: the client returns
	// as soon as it reads that state, so setting it after reading
	// IPERF_DONE races the client's status check (CI flake:
	// status still 测试中…).
	iperfSetStatus(fmt.Sprintf("上次%s %s，%.1f 秒，%.1f Mbps；监听中",
		dir, formatBytes(bytes), elapsed.Seconds(), mbps))
	if err := iperfWriteState(ctrl, iperfDisplayResults); err != nil {
		return
	}
	_, _ = iperfReadState(ctrl)
}
