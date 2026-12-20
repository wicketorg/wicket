package events

import (
	json "encoding/json/v2"
	"fmt"

	wicketv1 "github.com/wicketchat/wicket/gen/wicket/v1"
)

type systemEventJSON struct {
	Type         string `json:"type"`
	ActorPeerID  string `json:"actor_peer_id,omitempty"`
	ActorIsSelf  bool   `json:"actor_is_self,omitzero"`
	TargetPeerID string `json:"target_peer_id,omitempty"`
	TargetIsSelf bool   `json:"target_is_self,omitzero"`
	NewName      string `json:"new_name,omitempty"`
}

// EncodeSystemEvent serializes a structured SystemEvent for storage in messages.system_event_json.
func EncodeSystemEvent(ev *wicketv1.SystemEvent) (string, error) {
	if ev == nil || ev.GetType() == "" {
		return "", nil
	}
	b, err := json.Marshal(systemEventJSON{
		Type:         ev.GetType(),
		ActorPeerID:  ev.GetActorPeerId(),
		ActorIsSelf:  ev.GetActorIsSelf(),
		TargetPeerID: ev.GetTargetPeerId(),
		TargetIsSelf: ev.GetTargetIsSelf(),
		NewName:      ev.GetNewName(),
	})
	if err != nil {
		return "", fmt.Errorf("marshal system event: %w", err)
	}
	return string(b), nil
}

// DecodeSystemEvent parses a stored messages.system_event_json string into a proto SystemEvent.
func DecodeSystemEvent(raw string) *wicketv1.SystemEvent {
	if raw == "" {
		return nil
	}
	var parsed systemEventJSON
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil || parsed.Type == "" {
		return nil
	}
	return &wicketv1.SystemEvent{
		Type:         parsed.Type,
		ActorPeerId:  parsed.ActorPeerID,
		ActorIsSelf:  parsed.ActorIsSelf,
		TargetPeerId: parsed.TargetPeerID,
		TargetIsSelf: parsed.TargetIsSelf,
		NewName:      parsed.NewName,
	}
}
