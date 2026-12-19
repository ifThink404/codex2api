package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/tidwall/gjson"
)

// A self-reported UUID cannot identify a rewrite. Operators can attest the
// ingress of a dedicated API key. By default group identifiers as observed.
var cybDeviceRoutes = sync.OnceValue(func() map[int64]string {
	routes := make(map[int64]string)
	for _, item := range strings.Split(os.Getenv("CYB_AUDIT_DEVICE_ROUTES"), ",") {
		raw, mode, _ := strings.Cut(strings.TrimSpace(item), ":")
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			continue
		}
		if mode != "original" && mode != "rewritten" {
			mode = "unverified"
		}
		if old, exists := routes[id]; exists && old != mode {
			mode = "unverified"
		}
		routes[id] = mode
	}
	return routes
})

func promptIncidentDevice(c *gin.Context, keyID int64) database.PromptIncidentDevice {
	v, _ := c.Get(usageRequestDiagnosticsContextKey)
	d, _ := v.(*usageRequestDiagnostics)
	var incoming map[string]map[string]string
	if d != nil && d.rootCaptured {
		incoming = d.Incoming
	} else if c.Request != nil {
		incoming = incidentDeviceHeaders(c.Request.Header)
	}
	var signed string
	if v, ok := c.Get(newAPIPolicyMetaContextKey); ok {
		if p, ok := v.(verifiedNewAPIPolicyContext); ok && p.MetaVerified && p.APIKeyID == keyID {
			signed = diagnosticIdentifier(p.Meta.InstallationID)
		}
	}
	ws := c.Request != nil && isResponsesWebSocketUpgradeRequest(c.Request)
	repeatedTurn := c.Request != nil && len(c.Request.Header.Values(codexTurnMetadataHeader)) > 1
	result := classifyIncidentDevice(incoming, signed, ws, repeatedTurn, cybDeviceRoutes()[keyID])
	incomplete := (d != nil && d.Truncated) ||
		incoming["client_metadata"]["metadata_status"] != "" ||
		incoming["client_metadata.x-codex-turn-metadata"]["metadata_status"] != "" ||
		incoming["client_metadata.x_codex_turn_metadata"]["metadata_status"] != "" ||
		(!ws && incoming["turn_metadata_header"]["metadata_status"] != "")
	if d == nil || !d.rootCaptured {
		// Without the body, a lone ingress header is only an observation.
		if result.DeviceStatus == "original" {
			result.DeviceStatus = "observed"
		}
		if result.DeviceStatus == "missing" {
			result.DeviceStatus = "unavailable"
		}
	}
	if incomplete && (result.DeviceStatus == "original" || result.DeviceStatus == "observed" || result.DeviceStatus == "missing") {
		result.DeviceStatus = "unavailable"
	}
	return result
}

// A failure on an endpoint without a captured request body can still have
// explicit ingress headers. Keep this observation on the individual event.
func incidentDeviceHeaders(header http.Header) map[string]map[string]string {
	headers := make(map[string]string)
	for _, name := range []string{"X-Codex-Installation-Id", "X-Installation-Id", "X-Device-Id", "Oai-Device-Id"} {
		values := header.Values(name)
		if len(values) == 0 {
			continue
		}
		if len(values) > 1 || len(values[0]) > 16384 {
			headers[name+"_multiple"] = "true"
			continue
		}
		headers[name] = diagnosticIdentifier(values[0])
	}
	in := map[string]map[string]string{"headers": headers}
	if raw := header.Get(codexTurnMetadataHeader); raw != "" && len(raw) <= 16384 {
		in["turn_metadata_header"] = diagnosticMetadata(gjson.Parse(raw))
	}
	return in
}

type incidentDeviceCandidate struct {
	value, source string
	conflict      bool
}

func (d *incidentDeviceCandidate) add(value, source string, repeated bool) {
	if repeated {
		d.conflict = true
		return
	}
	if value == "" {
		return
	}
	if value == "invalid_type" {
		d.conflict = true
		return
	}
	if id, err := uuid.Parse(value); err == nil {
		if id == uuid.Nil {
			d.conflict = true
			return
		}
		value = id.String()
	}
	if d.value == "" {
		d.value, d.source = value, source
	} else if d.value != value {
		d.conflict = true
	}
}

// Inspect only the already bounded ingress snapshot, never the raw input or
// outbound headers. Installation and generic device IDs are separate domains.
func classifyIncidentDevice(in map[string]map[string]string, signed string, ws, repeatedTurn bool, route string) database.PromptIncidentDevice {
	status := route
	if status == "" {
		status = "observed"
	}
	var connection database.PromptIncidentDevice
	for _, kind := range []string{"installation", "device"} {
		confidence := status
		var frame, handshake, nested incidentDeviceCandidate
		handshake.conflict = repeatedTurn
		fields := []string{"installation_id", "installationId", "x-codex-installation-id", "x_codex_installation_id"}
		headers := []string{"X-Codex-Installation-Id", "X-Installation-Id"}
		if kind == "device" {
			fields = []string{"device_id", "deviceId", "x-device-id", "x_device_id"}
			headers = []string{"X-Device-Id", "Oai-Device-Id"}
		} else {
			handshake.add(signed, "signed_newapi", false)
		}
		for _, name := range fields {
			frame.add(in["client_metadata"][name], "client_metadata", false)
			frame.add(in["metadata.user_id"][name], "metadata.user_id", false)
			nested.add(in["client_metadata.x-codex-turn-metadata"][name], "turn_body", false)
			nested.add(in["client_metadata.x_codex_turn_metadata"][name], "turn_body", false)
			handshake.add(in["turn_metadata_header"][name], "turn_header", false)
		}
		for _, name := range headers {
			handshake.add(in["headers"][name], "header", in["headers"][name+"_multiple"] == "true")
		}
		// A connection identity may describe the first frame only. Even a
		// body-embedded turn envelope can be carried forward by a relay.
		connectionOnly := ws && frame.value == "" && !frame.conflict
		if connectionOnly {
			if nested.value != "" || nested.conflict {
				frame = nested
			} else {
				frame = handshake
			}
			if frame.value != "" && status != "rewritten" {
				confidence = "connection_only"
			}
		} else {
			frame.add(nested.value, nested.source, false)
			frame.conflict = frame.conflict || nested.conflict
			if !ws {
				handshake.add(frame.value, frame.source, false)
				handshake.conflict = handshake.conflict || frame.conflict
				frame = handshake
			}
		}
		if frame.conflict {
			return database.PromptIncidentDevice{DeviceStatus: "conflict", DeviceSource: kind}
		}
		if frame.value != "" {
			sum := sha256.Sum256([]byte("cyb-device-v1/" + kind + "/" + frame.value))
			candidate := database.PromptIncidentDevice{DeviceKey: hex.EncodeToString(sum[:]), DeviceSource: kind + "." + frame.source, DeviceStatus: confidence}
			if !connectionOnly {
				return candidate
			}
			if connection.DeviceKey == "" {
				connection = candidate
			}
		}
	}
	if connection.DeviceKey != "" {
		return connection
	}
	return database.PromptIncidentDevice{DeviceStatus: "missing"}
}
