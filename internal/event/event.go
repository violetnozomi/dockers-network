package event

import (
	"fmt"
	"time"
)

// Event 是一行 JSON 的公共格式。Source 标明实际观测点，便于以后加入其他来源。
type Event struct {
	Type            string    `json:"event_type"`
	Source          string    `json:"source"`
	Timestamp       time.Time `json:"timestamp"`
	BootNS          uint64    `json:"boot_timestamp_ns"`
	SrcIP           string    `json:"src_ip"`
	DstIP           string    `json:"dst_ip"`
	SrcPort         uint16    `json:"src_port"`
	DstPort         uint16    `json:"dst_port"`
	Protocol        string    `json:"protocol"`
	State           string    `json:"tcp_state"`
	Phase           string    `json:"phase"`
	Flags           []string  `json:"tcp_flags"`
	HandshakeSignal string    `json:"handshake_signal,omitempty"`
	Family          string    `json:"address_family"`
	Node            string    `json:"node"`
	BootID          string    `json:"boot_id"`
	NetNS           uint32    `json:"netns_inode,omitempty"`
	ConnectionID    string    `json:"connection_id,omitempty"`
	IDSource        string    `json:"connection_id_source"`
	OldState        string    `json:"old_state,omitempty"`
	NewState        string    `json:"new_state,omitempty"`
	OpenRole        string    `json:"open_role,omitempty"`
	Observation     string    `json:"observation,omitempty"`
	ConnectNS       *uint64   `json:"observed_connect_ns,omitempty"`
}

const (
	RetransSource = "tcp/tcp_retransmit_skb"
	StateSource   = "sock/inet_sock_set_state"
)

// 下标对应 Linux include/net/tcp_states.h 中的枚举值。
var states = [...]struct{ name, phase string }{
	1:  {"ESTABLISHED", "established"},
	2:  {"SYN_SENT", "handshake"},
	3:  {"SYN_RECV", "handshake"},
	4:  {"FIN_WAIT1", "closing"},
	5:  {"FIN_WAIT2", "closing"},
	6:  {"TIME_WAIT", "closing"},
	7:  {"CLOSE", "other"},
	8:  {"CLOSE_WAIT", "closing"},
	9:  {"LAST_ACK", "closing"},
	10: {"LISTEN", "other"},
	11: {"CLOSING", "closing"},
	12: {"NEW_SYN_RECV", "handshake"},
	13: {"BOUND_INACTIVE", "other"},
}

func classify(state uint8) (string, string) {
	if state == 0 || int(state) >= len(states) {
		return fmt.Sprintf("UNKNOWN(%d)", state), "other"
	}
	return states[state].name, states[state].phase
}

func flags(mask uint16) []string {
	names := [...]string{"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR", "AE"}
	result := make([]string, 0, 3)
	for bit, name := range names {
		if mask&(1<<bit) != 0 {
			result = append(result, name)
		}
	}
	return result
}
