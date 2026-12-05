package normalizer

import (
	"encoding/json"
	"testing"
)

// Preserve the synthetic metadata consumed by fusion and the replay-stable identity.
func TestWindowsBridgeFullIdentitySurvivesNormalization(t *testing.T) {
	n := newLenientNormalizer()
	identity := []interface{}{"synthetic-device", "Security", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "synthetic-host", 1}
	normalize := func(parts []interface{}, tenant string) *NormalizedEvent {
		t.Helper()
		encoded, err := json.Marshal(parts)
		if err != nil {
			t.Fatal(err)
		}
		external := "windows-v2:" + string(encoded)
		event, err := n.Normalize(&RawEvent{
			ConnectorID:   "11111111-1111-4111-8111-111111111111",
			ConnectorType: "windows_event", SourceFormat: "raw_json", TenantID: tenant,
			ReceivedAt: "2026-11-13T00:00:00Z",
			Payload: map[string]interface{}{
				"source": "windows_event", "external_id": external,
				"title": "Synthetic Windows Security EventID 1102", "severity": "info", "event_id": 1102,
				"hostname": parts[3], "created_at": "2026-11-13T00:00:00Z",
				"raw_event": map[string]interface{}{"EventID": 1102, "Channel": "Security", "synthetic": true, "receipt_identity": parts},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := nested(t, event.OcsfEvent, "finding.uid"); got != external {
			t.Fatalf("finding.uid = %v, want %s", got, external)
		}
		rawData, ok := event.OcsfEvent["raw_data"].(string)
		if !ok {
			t.Fatal("missing normalized raw_data")
		}
		var detectionFields struct {
			EventID int `json:"event_id"`
		}
		if err := json.Unmarshal([]byte(rawData), &detectionFields); err != nil {
			t.Fatal(err)
		}
		if detectionFields.EventID != 1102 {
			t.Fatalf("raw_data event_id = %d, want 1102", detectionFields.EventID)
		}
		return event
	}
	tenant := "22222222-2222-4222-8222-222222222222"
	first := normalize(identity, tenant)
	if replay := normalize(identity, tenant); replay.ID != first.ID {
		t.Fatal("identical retry changed event ID")
	}
	for i, replacement := range []interface{}{"other-device", "other-channel", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "other-host", 2} {
		parts := append([]interface{}{}, identity...)
		parts[i] = replacement
		if changed := normalize(parts, tenant); changed.ID == first.ID {
			t.Fatalf("identity dimension %d collided", i)
		}
	}
	if changed := normalize(identity, "33333333-3333-4333-8333-333333333333"); changed.ID == first.ID {
		t.Fatal("tenant IDs collided")
	}
}

func TestWindowsReceiptProvenanceSurvivesNormalization(t *testing.T) {
	n := newLenientNormalizer()
	external := "windows-receipt-v2:44444444-4444-4444-8444-444444444444"
	event, err := n.Normalize(&RawEvent{
		ConnectorID:   "11111111-1111-4111-8111-111111111111",
		ConnectorType: "windows_event",
		SourceFormat:  "raw_json",
		TenantID:      "22222222-2222-4222-8222-222222222222",
		ReceivedAt:    "2026-11-13T00:00:00Z",
		Payload: map[string]interface{}{
			"source": "windows_event", "external_id": external,
			"title": "Windows Security EventID 4624", "severity": "info", "event_id": 4624,
			"hostname":   "windows-receipt-11111111-1111-4111-8111-111111111111",
			"created_at": "2026-11-13T00:00:00+00:00",
			"raw_event": map[string]interface{}{
				"EventID": 4624, "synthetic": false, "provenance": "windows_security_receipt",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := nested(t, event.OcsfEvent, "finding.uid"); got != external {
		t.Fatalf("finding.uid = %v, want %s", got, external)
	}
	raw, ok := event.OcsfEvent["raw_data"].(string)
	if got := event.OcsfEvent["class_uid"]; got != classAuthentication {
		t.Fatalf("successful Windows logon class_uid = %v, want Authentication (%d)", got, classAuthentication)
	}
	if !ok {
		t.Fatal("missing normalized raw_data")
	}
	var fields struct {
		EventID int `json:"event_id"`
		Receipt struct {
			Synthetic  *bool  `json:"synthetic"`
			Provenance string `json:"provenance"`
		} `json:"raw_event"`
	}
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		t.Fatal(err)
	}
	if fields.EventID != 4624 || fields.Receipt.Synthetic == nil || *fields.Receipt.Synthetic ||
		fields.Receipt.Provenance != "windows_security_receipt" {
		t.Fatalf("missing receipt provenance or event code: %s", raw)
	}
}

func TestWindowsOperationalReceiptSurvivesNormalization(t *testing.T) {
	n := newLenientNormalizer()
	for _, tc := range []struct {
		channel, provider, title string
		code                     int
	}{
		{"System", "Microsoft-Windows-Kernel-Power", "Restart after an unclean shutdown", 41},
		{"Application", "Application Hang", "Application stopped responding", 1002},
	} {
		t.Run(tc.channel, func(t *testing.T) {
			const host = "windows-receipt-11111111-1111-4111-8111-111111111111"
			receipt := map[string]interface{}{
				"Channel": tc.channel, "Provider": tc.provider, "EventID": tc.code,
				"Level": 2, "synthetic": true, "provenance": "windows_operational_receipt",
			}
			event, err := n.Normalize(&RawEvent{
				ConnectorID: "11111111-1111-4111-8111-111111111111", ConnectorType: "windows_event",
				SourceFormat: "raw_json", TenantID: "22222222-2222-4222-8222-222222222222",
				Payload: map[string]interface{}{
					"source": "windows_event", "external_id": "windows-receipt-v2:" + tc.channel,
					"title": tc.title, "event_id": tc.code, "hostname": host, "severity": "medium",
					"created_at": "2026-11-13T00:00:00Z", "raw_event": receipt,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if event.OcsfEvent["windows_operational"] != true || event.OcsfEvent["class_uid"] != 0 ||
				event.OcsfEvent["severity_id"] != 3 ||
				nested(t, event.OcsfEvent, "device.name") != host {
				t.Fatalf("unexpected operational projection: %v", event.OcsfEvent)
			}
			var envelope struct {
				Receipt json.RawMessage `json:"raw_event"`
			}
			if err := json.Unmarshal([]byte(event.OcsfEvent["raw_data"].(string)), &envelope); err != nil {
				t.Fatal(err)
			}
			want, err := json.Marshal(receipt)
			if err != nil || string(envelope.Receipt) != string(want) {
				t.Fatalf("normalized receipt = %s, want %s", envelope.Receipt, want)
			}
		})
	}
}
