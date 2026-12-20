package group

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"uuid"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketchat/wicket/gen/wicket/v1"
	"github.com/wicketchat/wicket/internal/controloutbox"
	"github.com/wicketchat/wicket/internal/edge"
	"github.com/wicketchat/wicket/internal/events"
	"github.com/wicketchat/wicket/internal/nameutil"
	"github.com/wicketchat/wicket/internal/peerclient"
	"github.com/wicketchat/wicket/internal/peercrypto"
	"github.com/wicketchat/wicket/internal/store"
	"github.com/wicketchat/wicket/internal/store/sqlcgen"
)

const (
	// DefaultInviteTTL is the lifetime of signed GroupInviteProof tokens (7 days).
	DefaultInviteTTL = 7 * 24 * time.Hour

	// MaxPendingGroupInvitesPerInviter caps pending incoming group invites
	// accepted from any single inviter key.
	MaxPendingGroupInvitesPerInviter = 10

	inviteDirectionIncoming = "incoming"
	inviteDirectionOutgoing = "outgoing"
)

// Config configures the group membership Service.
type Config struct {
	// PublicURL is this server's canonical HTTPS external origin. Required.
	PublicURL string

	// InviteTTL controls GroupInviteProof expiration. Defaults to DefaultInviteTTL (7d).
	InviteTTL time.Duration

	// Registry provides cryptographic suites. Defaults to peercrypto.DefaultRegistry().
	Registry *peercrypto.Registry

	// Coder signs and verifies PeerService SignedEnvelopes.
	Coder *peercrypto.EnvelopeCoder

	// PeerClient performs outbound SSRF-checked HTTPS calls (e.g. GetServerKey).
	PeerClient *peerclient.Client

	// ControlOutbox delivers outbound control RPCs and background peer key checks.
	ControlOutbox *controloutbox.Worker

	// PeerKeyLimiter optionally rate-limits verified peer requests by key_id.
	PeerKeyLimiter *edge.Limiter

	// GroupEventLimiter optionally rate-limits group events by (group_id, actor_key_id).
	GroupEventLimiter *edge.Limiter

	// IsOwnAudience reports whether a signed envelope audience is this server. Required.
	IsOwnAudience func(audience string) bool

	// Now overrides time.Now for deterministic tests.
	Now func() time.Time

	// Logger records operational diagnostics. Defaults to slog.Default().
	Logger *slog.Logger
}

// Service implements signed group membership ClientService and PeerService RPCs.
type Service struct {
	store             *store.Store
	publicURL         string
	inviteTTL         time.Duration
	registry          *peercrypto.Registry
	coder             *peercrypto.EnvelopeCoder
	peerClient        *peerclient.Client
	controlOutbox     *controloutbox.Worker
	peerKeyLimiter    *edge.Limiter
	groupEventLimiter *edge.Limiter
	isOwnAudience     func(string) bool
	now               func() time.Time
	logger            *slog.Logger
}

// NewService constructs a group Service backed by st and registers its
// control_outbox RPC handlers when cfg.ControlOutbox is provided.
func NewService(st *store.Store, cfg Config) (*Service, error) {
	if st == nil {
		return nil, errors.New("store is required")
	}
	if cfg.IsOwnAudience == nil {
		return nil, errors.New("IsOwnAudience is required")
	}
	publicURL, err := peerclient.NormalizeBaseURL(cfg.PublicURL)
	if err != nil {
		return nil, fmt.Errorf("invalid public URL: %w", err)
	}

	inviteTTL := cfg.InviteTTL
	if inviteTTL <= 0 {
		inviteTTL = DefaultInviteTTL
	}

	registry := cfg.Registry
	if registry == nil {
		registry = peercrypto.DefaultRegistry()
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	coder := cfg.Coder
	if coder == nil {
		coder = peercrypto.NewEnvelopeCoder(
			peercrypto.WithRegistry(registry),
			peercrypto.WithClock(nowFn),
		)
	}

	pc := cfg.PeerClient
	if pc == nil {
		pc = peerclient.New(peerclient.Config{})
	}

	s := &Service{
		store:             st,
		publicURL:         publicURL,
		inviteTTL:         inviteTTL,
		registry:          registry,
		coder:             coder,
		peerClient:        pc,
		controlOutbox:     cfg.ControlOutbox,
		peerKeyLimiter:    cfg.PeerKeyLimiter,
		groupEventLimiter: cfg.GroupEventLimiter,
		isOwnAudience:     cfg.IsOwnAudience,
		now:               nowFn,
		logger:            cmp.Or(cfg.Logger, slog.Default()),
	}

	if s.controlOutbox != nil {
		s.controlOutbox.Register(controloutbox.RPCTypeDeliverGroupInvite, controloutbox.Handler{
			RequiresPeerKey:    true,
			Deliver:            s.deliverGroupInviteTask,
			OnPermanentFailure: s.onDeliverGroupInvitePermanentFailure,
		})
		s.controlOutbox.Register(controloutbox.RPCTypeDeliverGroupEvent, controloutbox.Handler{
			RequiresPeerKey: true,
			Deliver:         s.deliverGroupEventTask,
		})
		s.controlOutbox.Register(controloutbox.RPCTypeRequestDirectMessage, controloutbox.Handler{
			RequiresPeerKey:    true,
			Deliver:            s.deliverRequestDirectMessageTask,
			OnPermanentFailure: s.onRequestDirectMessagePermanentFailure,
		})
		s.controlOutbox.Register(controloutbox.RPCTypeRespondDirectMessage, controloutbox.Handler{
			RequiresPeerKey: true,
			Deliver:         s.deliverRespondDirectMessageTask,
		})
		s.controlOutbox.SetPendingPeerMaterializer(s.materializePromotedPeerTx)
	}

	return s, nil
}

// CreateGroup creates a new group with the local owner as admin, persists an
// initial 1-member admin-signed GroupSnapshot, and enqueues DeliverGroupInvite
// for each selected 1-on-1 contact.
func (s *Service) CreateGroup(
	ctx context.Context,
	req *connect.Request[wicketv1.CreateGroupRequest],
) (*connect.Response[wicketv1.CreateGroupResponse], error) {
	name, err := validateGroupName(req.Msg.GetName())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}

	uniqueContactIDs := make([]string, 0, len(req.Msg.GetContactIds()))
	seen := make(map[string]struct{}, len(req.Msg.GetContactIds()))
	for _, raw := range req.Msg.GetContactIds() {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		uniqueContactIDs = append(uniqueContactIDs, id)
	}
	if 1+len(uniqueContactIDs) > MaxGroupMembers {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("group cannot exceed %d members", MaxGroupMembers))
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}
	localDisplayName, err := s.loadLocalDisplayName(ctx)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UnixMilli()
	groupID := uuid.NewV7().String()

	initialSnap, err := peercrypto.SignGroupSnapshot(s.registry, &wicketv1.GroupSnapshot{
		GroupId:          groupID,
		GroupName:        name,
		SnapshotAtUnixMs: nowMs,
		SuiteId:          localKey.SuiteID,
		SignerKeyId:      localKey.KeyID,
		Roster: []*wicketv1.GroupMemberRef{
			{
				BaseUrl:     s.publicURL,
				DisplayName: localDisplayName,
				KeyId:       localKey.KeyID,
				Role:        RoleOwner,
			},
		},
	}, localKey.PrivateKey)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("sign initial group snapshot: %w", err))
	}
	snapBytes, err := proto.Marshal(initialSnap)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("marshal initial group snapshot: %w", err))
	}

	var convProto *wicketv1.Conversation
	var eventIDs []int64
	enqueued := false

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		type contactTarget struct {
			peer sqlcgen.Peer
			key  sqlcgen.PeerKey
		}
		targets := make([]contactTarget, 0, len(uniqueContactIDs))
		for _, contactID := range uniqueContactIDs {
			p, lookupErr := q.GetPeerByPublicID(ctx, contactID)
			if lookupErr != nil {
				if errors.Is(lookupErr, sql.ErrNoRows) {
					return connect.NewError(connect.CodeNotFound, fmt.Errorf("contact %q not found", contactID))
				}
				return fmt.Errorf("lookup contact %q: %w", contactID, lookupErr)
			}
			if p.IsContact == 0 {
				return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("peer %q is not a verified 1-on-1 contact", contactID))
			}
			keys, keysErr := q.ListPeerKeysByPeerID(ctx, p.ID)
			if keysErr != nil {
				return fmt.Errorf("list keys for contact %q: %w", contactID, keysErr)
			}
			if len(keys) == 0 {
				return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("contact %q has no verified signing key", contactID))
			}
			targets = append(targets, contactTarget{peer: p, key: keys[len(keys)-1]})
		}

		conv, insErr := q.InsertGroupConversation(ctx, sqlcgen.InsertGroupConversationParams{
			PublicID:         groupID,
			Name:             name,
			OwnRole:          RoleOwner,
			BaseSnapshot:     snapBytes,
			BaseSnapshotHash: initialSnap.GetSnapshotHash(),
			LeftAt:           sql.NullInt64{},
			CreatedAt:        nowMs,
			UpdatedAt:        nowMs,
		})
		if insErr != nil {
			return fmt.Errorf("insert group conversation: %w", insErr)
		}

		for _, target := range targets {
			invProto, invErr := s.createAndEnqueueInviteTx(ctx, q, localKey, localDisplayName, groupID, name, initialSnap, snapBytes, target.peer, target.key, nowMs)
			if invErr != nil {
				return invErr
			}
			ev, evErr := events.InsertTx(ctx, q, events.GroupInviteUpdated(invProto), nowMs)
			if evErr != nil {
				return evErr
			}
			eventIDs = append(eventIDs, ev.ID)
			enqueued = true
		}

		convProto = &wicketv1.Conversation{
			Id:              conv.PublicID,
			Kind:            conv.Kind,
			Name:            conv.Name,
			OwnRole:         conv.OwnRole,
			MemberCount:     1,
			UpdatedAtUnixMs: conv.UpdatedAt,
		}
		ev, evErr := events.InsertTx(ctx, q, events.GroupUpdated(convProto), nowMs)
		if evErr != nil {
			return evErr
		}
		eventIDs = append(eventIDs, ev.ID)
		return nil
	})
	if err != nil {
		return nil, toConnectError(err)
	}

	s.notifyEvents(eventIDs)
	if enqueued {
		s.wakeControlOutbox()
	}

	return connect.NewResponse(&wicketv1.CreateGroupResponse{
		Conversation: convProto,
	}), nil
}

// ListGroupMembers returns the group's members with the local owner first (when active).
func (s *Service) ListGroupMembers(
	ctx context.Context,
	req *connect.Request[wicketv1.ListGroupMembersRequest],
) (*connect.Response[wicketv1.ListGroupMembersResponse], error) {
	convID := strings.TrimSpace(req.Msg.GetConversationId())
	if convID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("conversation_id is required"))
	}

	conv, err := s.store.Reader().GetConversationByPublicID(ctx, convID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("conversation not found"))
		}
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("lookup conversation: %w", err))
	}
	if conv.Kind != "group" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("conversation is not a group"))
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}
	localDisplayName, err := s.loadLocalDisplayName(ctx)
	if err != nil {
		return nil, err
	}

	rows, err := s.store.Reader().ListGroupMembersWithDetails(ctx, conv.ID)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("list group members: %w", err))
	}

	members := make([]*wicketv1.GroupMember, 0, len(rows)+1)
	if !conv.LeftAt.Valid {
		members = append(members, &wicketv1.GroupMember{
			DisplayName:    localDisplayName,
			BaseUrl:        s.publicURL,
			KeyId:          localKey.KeyID,
			Role:           conv.OwnRole,
			IsSelf:         true,
			IsContact:      false,
			KeyVerified:    true,
			JoinedAtUnixMs: conv.CreatedAt,
		})
	}
	for _, r := range rows {
		members = append(members, &wicketv1.GroupMember{
			PeerId:              r.PeerPublicID,
			DisplayName:         r.DisplayName,
			BaseUrl:             r.BaseUrl,
			KeyId:               r.KeyID,
			Role:                r.Role,
			IsSelf:              false,
			IsContact:           r.IsContact == 1,
			KeyVerified:         true,
			ConsecutiveFailures: int32(r.ConsecutiveFailures), //nolint:gosec // bounded failure counter
			JoinedAtUnixMs:      r.JoinedAt,
			IsBlocked:           r.IsBlocked == 1,
		})
	}

	return connect.NewResponse(&wicketv1.ListGroupMembersResponse{
		Members: members,
	}), nil
}

// RenameGroup renames a group as an active admin and fans out GROUP_RENAMED.
func (s *Service) RenameGroup(
	ctx context.Context,
	req *connect.Request[wicketv1.RenameGroupRequest],
) (*connect.Response[wicketv1.RenameGroupResponse], error) {
	convID := strings.TrimSpace(req.Msg.GetConversationId())
	if convID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("conversation_id is required"))
	}
	name, err := validateGroupName(req.Msg.GetName())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UnixMilli()

	var convProto *wicketv1.Conversation
	var eventIDs []int64
	enqueued := false

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		conv, checkErr := requireActiveGroupAdminOrOwnerTx(ctx, q, convID)
		if checkErr != nil {
			return checkErr
		}

		evTs, tsErr := nextLocalEventTimestampTx(ctx, q, conv, localKey.KeyID, nowMs)
		if tsErr != nil {
			return tsErr
		}
		evReq, signErr := s.signLocalGroupEvent(localKey, &wicketv1.DeliverGroupEventRequest{
			GroupId:         conv.PublicID,
			EventType:       EventGroupRenamed,
			ActorKeyId:      localKey.KeyID,
			GroupName:       name,
			TimestampUnixMs: evTs,
		})
		if signErr != nil {
			return signErr
		}
		if insErr := insertGroupEventFromReqTx(ctx, q, evReq, nowMs); insErr != nil {
			return insErr
		}

		var folded *FoldedState
		var woke bool
		var settleIDs []int64
		var foldErr error
		convProto, folded, woke, settleIDs, foldErr = s.foldAndMaterializeTx(ctx, q, conv.ID, localKey.KeyID, nowMs)
		if foldErr != nil {
			return foldErr
		}
		eventIDs = append(eventIDs, settleIDs...)
		if woke {
			enqueued = true
		}

		if compactErr := s.compactGroupSnapshotIfNeededTx(ctx, q, conv.ID, localKey, nowMs); compactErr != nil {
			return compactErr
		}

		recipients, recErr := q.ListConversationMemberPeerIDs(ctx, conv.ID)
		if recErr != nil {
			return fmt.Errorf("list group recipients: %w", recErr)
		}
		if fanErr := s.enqueueGroupEventFanoutTx(ctx, q, evReq, recipients, nowMs); fanErr != nil {
			return fanErr
		}
		if len(recipients) > 0 {
			enqueued = true
		}

		if folded.AppliedEvents[evReq.GetEventId()] {
			sysEvID, sysErr := insertSystemMessageTx(ctx, q, conv.ID, conv.PublicID, fmt.Sprintf("You renamed the group to %s", name), &wicketv1.SystemEvent{
				Type:        EventGroupRenamed,
				ActorIsSelf: true,
				NewName:     name,
			}, nowMs)
			if sysErr != nil {
				return sysErr
			}
			eventIDs = append(eventIDs, sysEvID)
		}

		ev, evErr := events.InsertTx(ctx, q, events.GroupUpdated(convProto), nowMs)
		if evErr != nil {
			return evErr
		}
		eventIDs = append(eventIDs, ev.ID)
		return nil
	})
	if err != nil {
		return nil, toConnectError(err)
	}

	s.notifyEvents(eventIDs)
	if enqueued {
		s.wakeControlOutbox()
	}

	return connect.NewResponse(&wicketv1.RenameGroupResponse{
		Conversation: convProto,
	}), nil
}

// InviteToGroup signs a fresh GroupInviteProof and GroupSnapshot for a 1-on-1
// contact and enqueues DeliverGroupInvite via control_outbox.
func (s *Service) InviteToGroup(
	ctx context.Context,
	req *connect.Request[wicketv1.InviteToGroupRequest],
) (*connect.Response[wicketv1.InviteToGroupResponse], error) {
	convID := strings.TrimSpace(req.Msg.GetConversationId())
	contactID := strings.TrimSpace(req.Msg.GetContactId())
	if convID == "" || contactID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("conversation_id and contact_id are required"))
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}
	localDisplayName, err := s.loadLocalDisplayName(ctx)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UnixMilli()
	var inviteProto *wicketv1.GroupInvite
	var brokerEventID int64

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		conv, checkErr := requireActiveGroupAdminOrOwnerTx(ctx, q, convID)
		if checkErr != nil {
			return checkErr
		}

		targetPeer, lookupErr := q.GetPeerByPublicID(ctx, contactID)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, errors.New("contact not found"))
			}
			return fmt.Errorf("lookup contact: %w", lookupErr)
		}
		if targetPeer.IsContact == 0 {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("only verified 1-on-1 contacts can be invited"))
		}
		keys, keysErr := q.ListPeerKeysByPeerID(ctx, targetPeer.ID)
		if keysErr != nil {
			return fmt.Errorf("list contact keys: %w", keysErr)
		}
		if len(keys) == 0 {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("contact has no verified signing key"))
		}
		targetKey := keys[len(keys)-1]

		members, memErr := q.ListGroupMembersWithDetails(ctx, conv.ID)
		if memErr != nil {
			return fmt.Errorf("list group members: %w", memErr)
		}
		for _, m := range members {
			if m.PeerID == targetPeer.ID {
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("contact is already a member of this group"))
			}
		}
		rosterSize, alreadyInRoster, sizeErr := groupRosterStateTx(ctx, q, conv, members, localKey.KeyID, targetKey.KeyID, nowMs)
		if sizeErr != nil {
			return sizeErr
		}
		if alreadyInRoster {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("contact is already a member of this group"))
		}
		if rosterSize >= MaxGroupMembers {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("group has reached the %d-member limit", MaxGroupMembers))
		}

		snap, snapErr := s.buildSignedSnapshotTx(ctx, q, conv, localKey, localDisplayName, nowMs)
		if snapErr != nil {
			return snapErr
		}
		snapBytes, marshalErr := proto.Marshal(snap)
		if marshalErr != nil {
			return fmt.Errorf("marshal group snapshot: %w", marshalErr)
		}

		var invErr error
		inviteProto, invErr = s.createAndEnqueueInviteTx(ctx, q, localKey, localDisplayName, conv.PublicID, conv.Name, snap, snapBytes, targetPeer, targetKey, nowMs)
		if invErr != nil {
			return invErr
		}

		ev, evErr := events.InsertTx(ctx, q, events.GroupInviteUpdated(inviteProto), nowMs)
		if evErr != nil {
			return evErr
		}
		brokerEventID = ev.ID
		return nil
	})
	if err != nil {
		return nil, toConnectError(err)
	}

	s.store.Broker().Notify(brokerEventID)
	s.wakeControlOutbox()

	return connect.NewResponse(&wicketv1.InviteToGroupResponse{
		Invite: inviteProto,
	}), nil
}

// ListGroupInvites returns all stored incoming and outgoing group invites.
func (s *Service) ListGroupInvites(
	ctx context.Context,
	_ *connect.Request[wicketv1.ListGroupInvitesRequest],
) (*connect.Response[wicketv1.ListGroupInvitesResponse], error) {
	rows, err := s.store.Reader().ListGroupInvites(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("list group invites: %w", err))
	}

	nowMs := s.now().UnixMilli()
	invites := make([]*wicketv1.GroupInvite, 0, len(rows))
	for _, r := range rows {
		invites = append(invites, groupInviteRowToProto(r, nowMs))
	}

	return connect.NewResponse(&wicketv1.ListGroupInvitesResponse{
		Invites: invites,
	}), nil
}

// RevokeGroupInvite marks a pending outgoing group invite as revoked (owner or
// admin only), records it as consumed, and fans out INVITE_REVOKED.
func (s *Service) RevokeGroupInvite(
	ctx context.Context,
	req *connect.Request[wicketv1.RevokeGroupInviteRequest],
) (*connect.Response[wicketv1.RevokeGroupInviteResponse], error) {
	inviteID := strings.TrimSpace(req.Msg.GetInviteId())
	if inviteID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invite_id is required"))
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UnixMilli()
	var inviteProto *wicketv1.GroupInvite
	var eventIDs []int64
	enqueued := false

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		inv, lookupErr := q.GetGroupInviteByInviteID(ctx, inviteID)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, errors.New("group invite not found"))
			}
			return fmt.Errorf("lookup group invite: %w", lookupErr)
		}
		if inv.Direction != inviteDirectionOutgoing {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("only outgoing group invites can be revoked"))
		}
		if inv.Status != InviteStatusPending {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("group invite is already %s", inv.Status))
		}

		conv, checkErr := requireActiveGroupAdminOrOwnerTx(ctx, q, inv.GroupID)
		if checkErr != nil {
			return checkErr
		}

		updatedInv, updErr := q.UpdateGroupInviteStatus(ctx, sqlcgen.UpdateGroupInviteStatusParams{
			Status:    InviteStatusRevoked,
			UpdatedAt: nowMs,
			InviteID:  inviteID,
		})
		if updErr != nil {
			return fmt.Errorf("mark group invite revoked: %w", updErr)
		}
		if consErr := q.InsertGroupConsumedInvite(ctx, sqlcgen.InsertGroupConsumedInviteParams{
			GroupID:    conv.PublicID,
			InviteID:   inviteID,
			ExpiresAt:  sql.NullInt64{Int64: inv.ExpiresAt, Valid: true},
			ConsumedAt: nowMs,
		}); consErr != nil {
			return fmt.Errorf("record revoked invite: %w", consErr)
		}
		if delErr := q.DeleteControlOutboxByRPCTypeAndDedupeKey(ctx, sqlcgen.DeleteControlOutboxByRPCTypeAndDedupeKeyParams{
			RpcType:   controloutbox.RPCTypeDeliverGroupInvite,
			DedupeKey: inviteID,
		}); delErr != nil {
			return fmt.Errorf("delete queued group invite outbox row: %w", delErr)
		}

		evTs, tsErr := nextLocalEventTimestampTx(ctx, q, conv, localKey.KeyID, nowMs)
		if tsErr != nil {
			return tsErr
		}
		evReq, signErr := s.signLocalGroupEvent(localKey, &wicketv1.DeliverGroupEventRequest{
			GroupId:         conv.PublicID,
			EventType:       EventInviteRevoked,
			ActorKeyId:      localKey.KeyID,
			InviteId:        inviteID,
			TimestampUnixMs: evTs,
		})
		if signErr != nil {
			return signErr
		}
		if insErr := insertGroupEventFromReqTx(ctx, q, evReq, nowMs); insErr != nil {
			return insErr
		}

		convProto, _, woke, settleIDs, foldErr := s.foldAndMaterializeTx(ctx, q, conv.ID, localKey.KeyID, nowMs)
		if foldErr != nil {
			return foldErr
		}
		eventIDs = append(eventIDs, settleIDs...)
		if woke {
			enqueued = true
		}

		if compactErr := s.compactGroupSnapshotIfNeededTx(ctx, q, conv.ID, localKey, nowMs); compactErr != nil {
			return compactErr
		}

		recipients, recErr := q.ListConversationMemberPeerIDs(ctx, conv.ID)
		if recErr != nil {
			return fmt.Errorf("list group recipients: %w", recErr)
		}
		if fanErr := s.enqueueGroupEventFanoutTx(ctx, q, evReq, recipients, nowMs); fanErr != nil {
			return fanErr
		}
		if len(recipients) > 0 {
			enqueued = true
		}

		inviteProto = groupInviteRowToProto(updatedInv, nowMs)
		evInv, evErr := events.InsertTx(ctx, q, events.GroupInviteUpdated(inviteProto), nowMs)
		if evErr != nil {
			return evErr
		}
		evGrp, evErr := events.InsertTx(ctx, q, events.GroupUpdated(convProto), nowMs)
		if evErr != nil {
			return evErr
		}
		eventIDs = append(eventIDs, evInv.ID, evGrp.ID)
		return nil
	})
	if err != nil {
		return nil, toConnectError(err)
	}

	s.notifyEvents(eventIDs)
	if enqueued {
		s.wakeControlOutbox()
	}

	return connect.NewResponse(&wicketv1.RevokeGroupInviteResponse{
		Invite: inviteProto,
	}), nil
}

// SetPeerBlocked blocks or unblocks a group-only peer. 1-on-1 contacts must be
// removed with RemoveContact instead.
func (s *Service) SetPeerBlocked(
	ctx context.Context,
	req *connect.Request[wicketv1.SetPeerBlockedRequest],
) (*connect.Response[wicketv1.SetPeerBlockedResponse], error) {
	peerPublicID := strings.TrimSpace(req.Msg.GetPeerId())
	if peerPublicID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("peer_id is required"))
	}

	var blockedVal int64
	if req.Msg.GetBlocked() {
		blockedVal = 1
	}
	nowMs := s.now().UnixMilli()

	err := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		peerRow, lookupErr := q.GetPeerByPublicID(ctx, peerPublicID)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, errors.New("peer not found"))
			}
			return fmt.Errorf("lookup peer: %w", lookupErr)
		}
		if peerRow.IsContact == 1 {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("cannot block a 1-on-1 contact; remove the contact instead"))
		}
		if updErr := q.SetPeerBlocked(ctx, sqlcgen.SetPeerBlockedParams{
			IsBlocked: blockedVal,
			UpdatedAt: nowMs,
			ID:        peerRow.ID,
		}); updErr != nil {
			return fmt.Errorf("update peer blocked status: %w", updErr)
		}
		return nil
	})
	if err != nil {
		return nil, toConnectError(err)
	}

	return connect.NewResponse(&wicketv1.SetPeerBlockedResponse{}), nil
}

// RespondGroupInvite accepts or declines a pending incoming group invite.
func (s *Service) RespondGroupInvite(
	ctx context.Context,
	req *connect.Request[wicketv1.RespondGroupInviteRequest],
) (*connect.Response[wicketv1.RespondGroupInviteResponse], error) {
	inviteID := strings.TrimSpace(req.Msg.GetInviteId())
	if inviteID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invite_id is required"))
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}
	localDisplayName, err := s.loadLocalDisplayName(ctx)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UnixMilli()
	var inviteProto *wicketv1.GroupInvite
	var convProto *wicketv1.Conversation
	var eventIDs []int64
	expired := false
	enqueued := false

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		inv, lookupErr := q.GetGroupInviteByInviteID(ctx, inviteID)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, errors.New("group invite not found"))
			}
			return fmt.Errorf("lookup group invite: %w", lookupErr)
		}
		if inv.Direction != inviteDirectionIncoming {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("only incoming group invites can be responded to"))
		}
		if inv.Status != InviteStatusPending {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("group invite is already %s", inv.Status))
		}
		if inv.ExpiresAt <= nowMs {
			updated, expErr := q.UpdateGroupInviteStatus(ctx, sqlcgen.UpdateGroupInviteStatusParams{
				Status:    InviteStatusExpired,
				UpdatedAt: nowMs,
				InviteID:  inviteID,
			})
			if expErr != nil {
				return fmt.Errorf("mark invite expired: %w", expErr)
			}
			ev, evErr := events.InsertTx(ctx, q, events.GroupInviteUpdated(groupInviteRowToProto(updated, nowMs)), nowMs)
			if evErr != nil {
				return evErr
			}
			eventIDs = append(eventIDs, ev.ID)
			expired = true
			return nil
		}

		if !req.Msg.GetAccept() {
			updated, updErr := q.UpdateGroupInviteStatus(ctx, sqlcgen.UpdateGroupInviteStatusParams{
				Status:    InviteStatusDeclined,
				UpdatedAt: nowMs,
				InviteID:  inviteID,
			})
			if updErr != nil {
				return fmt.Errorf("decline group invite: %w", updErr)
			}
			if consErr := q.InsertGroupConsumedInvite(ctx, sqlcgen.InsertGroupConsumedInviteParams{
				GroupID:    inv.GroupID,
				InviteID:   inviteID,
				ExpiresAt:  sql.NullInt64{Int64: inv.ExpiresAt, Valid: true},
				ConsumedAt: nowMs,
			}); consErr != nil {
				return fmt.Errorf("record declined invite: %w", consErr)
			}
			inviteProto = groupInviteRowToProto(updated, nowMs)
			ev, evErr := events.InsertTx(ctx, q, events.GroupInviteUpdated(inviteProto), nowMs)
			if evErr != nil {
				return evErr
			}
			eventIDs = append(eventIDs, ev.ID)
			return nil
		}

		var proof wicketv1.GroupInviteProof
		if unmErr := unmarshalDiscardUnknown(inv.Proof, &proof); unmErr != nil {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("stored invite proof is invalid"))
		}
		var snap wicketv1.GroupSnapshot
		if unmErr := unmarshalDiscardUnknown(inv.Snapshot, &snap); unmErr != nil {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("stored group snapshot is invalid"))
		}

		inviterKey, keyErr := q.GetPeerWithKeyByKeyID(ctx, inv.InviterKeyID)
		if keyErr != nil {
			if errors.Is(keyErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("inviter key is no longer trusted"))
			}
			return fmt.Errorf("lookup inviter key: %w", keyErr)
		}
		if verifyErr := peercrypto.VerifyGroupInviteProof(s.registry, &proof, inviterKey.PublicKey); verifyErr != nil {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("invalid invite proof signature: %w", verifyErr))
		}
		if verifyErr := peercrypto.VerifyGroupSnapshot(s.registry, &snap, inviterKey.PublicKey); verifyErr != nil {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("invalid group snapshot signature: %w", verifyErr))
		}
		if proof.GetInviteeKeyId() != localKey.KeyID {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("group invite proof is for a different server key"))
		}

		alreadyInRoster := slices.ContainsFunc(snap.GetRoster(), func(m *wicketv1.GroupMemberRef) bool {
			return m.GetKeyId() == localKey.KeyID
		})
		if !alreadyInRoster && len(snap.GetRoster()) >= MaxGroupMembers {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("group has reached the %d-member limit", MaxGroupMembers))
		}

		var convID int64
		existingConv, convErr := q.GetConversationByPublicID(ctx, inv.GroupID)
		switch {
		case convErr == nil:
			if existingConv.Kind != "group" {
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("conversation ID conflicts with non-group conversation"))
			}
			if !existingConv.LeftAt.Valid {
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("already an active member of this group"))
			}
			lastFolded, foldCheckErr := foldConversationTx(ctx, q, existingConv, localKey.KeyID, nowMs)
			if foldCheckErr != nil {
				return foldCheckErr
			}
			inviterMember, knownInviter := lastFolded.Roster[inv.InviterKeyID]
			inviterWasAdmin := knownInviter && isAdminOrOwner(inviterMember.Role)
			signerMember, knownSigner := lastFolded.Roster[snap.GetSignerKeyId()]
			signerWasAdmin := knownSigner && isAdminOrOwner(signerMember.Role)
			isDescendant := false
			if signerWasAdmin && len(existingConv.BaseSnapshot) > 0 && existingConv.BaseSnapshotHash != "" {
				var curSnap wicketv1.GroupSnapshot
				if unmarshalDiscardUnknown(existingConv.BaseSnapshot, &curSnap) == nil {
					if snap.GetPrevSnapshotHash() == existingConv.BaseSnapshotHash &&
						snap.GetSnapshotAtUnixMs() >= curSnap.GetSnapshotAtUnixMs() {
						isDescendant = true
					}
				}
			}
			if !inviterWasAdmin && !isDescendant {
				return connect.NewError(connect.CodePermissionDenied, errors.New("inviter is not a known owner or admin and snapshot is not signed by a known owner or admin"))
			}
			if updSnapErr := q.UpdateGroupBaseSnapshot(ctx, sqlcgen.UpdateGroupBaseSnapshotParams{
				BaseSnapshot:     inv.Snapshot,
				BaseSnapshotHash: snap.GetSnapshotHash(),
				UpdatedAt:        nowMs,
				ID:               existingConv.ID,
			}); updSnapErr != nil {
				return fmt.Errorf("update base snapshot on rejoin: %w", updSnapErr)
			}
			convID = existingConv.ID
		case errors.Is(convErr, sql.ErrNoRows):
			created, insErr := q.InsertGroupConversation(ctx, sqlcgen.InsertGroupConversationParams{
				PublicID:         inv.GroupID,
				Name:             nameutil.SanitizeTruncate(snap.GetGroupName()),
				OwnRole:          RoleMember,
				BaseSnapshot:     inv.Snapshot,
				BaseSnapshotHash: snap.GetSnapshotHash(),
				LeftAt:           sql.NullInt64{},
				CreatedAt:        nowMs,
				UpdatedAt:        nowMs,
			})
			if insErr != nil {
				return fmt.Errorf("create group conversation: %w", insErr)
			}
			convID = created.ID
		default:
			return fmt.Errorf("lookup group conversation: %w", convErr)
		}

		for _, cid := range snap.GetConsumedInviteIds() {
			if cid == "" {
				continue
			}
			if consErr := q.InsertGroupConsumedInvite(ctx, sqlcgen.InsertGroupConsumedInviteParams{
				GroupID:    inv.GroupID,
				InviteID:   cid,
				ExpiresAt:  sql.NullInt64{},
				ConsumedAt: nowMs,
			}); consErr != nil {
				return fmt.Errorf("seed consumed invite: %w", consErr)
			}
		}
		if consErr := q.InsertGroupConsumedInvite(ctx, sqlcgen.InsertGroupConsumedInviteParams{
			GroupID:    inv.GroupID,
			InviteID:   proof.GetInviteId(),
			ExpiresAt:  sql.NullInt64{Int64: proof.GetExpiresAtUnixMs(), Valid: true},
			ConsumedAt: nowMs,
		}); consErr != nil {
			return fmt.Errorf("record consumed invite: %w", consErr)
		}

		reloadedConv, relErr := q.GetConversationByID(ctx, convID)
		if relErr != nil {
			return fmt.Errorf("reload group conversation for join event: %w", relErr)
		}
		evTs, tsErr := nextLocalEventTimestampTx(ctx, q, reloadedConv, localKey.KeyID, nowMs)
		if tsErr != nil {
			return tsErr
		}
		joinReq, signErr := s.signLocalGroupEvent(localKey, &wicketv1.DeliverGroupEventRequest{
			GroupId:           inv.GroupID,
			EventType:         EventMemberJoined,
			ActorKeyId:        localKey.KeyID,
			TargetKeyId:       localKey.KeyID,
			TargetBaseUrl:     s.publicURL,
			TargetDisplayName: localDisplayName,
			InviteProof:       &proof,
			TimestampUnixMs:   evTs,
		})
		if signErr != nil {
			return signErr
		}
		if insEvErr := insertGroupEventFromReqTx(ctx, q, joinReq, nowMs); insEvErr != nil {
			return insEvErr
		}

		var folded *FoldedState
		var woke bool
		var settleIDs []int64
		var foldErr error
		convProto, folded, woke, settleIDs, foldErr = s.foldAndMaterializeTx(ctx, q, convID, localKey.KeyID, nowMs)
		if foldErr != nil {
			return foldErr
		}
		eventIDs = append(eventIDs, settleIDs...)
		if convProto.GetLeftAtUnixMs() != 0 {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("group invite did not grant active membership"))
		}
		if woke {
			enqueued = true
		}

		updatedInv, updErr := q.UpdateGroupInviteStatus(ctx, sqlcgen.UpdateGroupInviteStatusParams{
			Status:    InviteStatusAccepted,
			UpdatedAt: nowMs,
			InviteID:  inviteID,
		})
		if updErr != nil {
			return fmt.Errorf("mark invite accepted: %w", updErr)
		}
		inviteProto = groupInviteRowToProto(updatedInv, nowMs)

		recipients, recErr := q.ListConversationMemberPeerIDs(ctx, convID)
		if recErr != nil {
			return fmt.Errorf("list group members for join fanout: %w", recErr)
		}
		if fanErr := s.enqueueGroupEventFanoutTx(ctx, q, joinReq, recipients, nowMs); fanErr != nil {
			return fanErr
		}
		if len(recipients) > 0 {
			enqueued = true
		}

		if folded.AppliedEvents[joinReq.GetEventId()] {
			sysEvID, sysErr := insertSystemMessageTx(ctx, q, convID, inv.GroupID, "You joined", &wicketv1.SystemEvent{
				Type:         EventMemberJoined,
				ActorIsSelf:  true,
				TargetIsSelf: true,
			}, nowMs)
			if sysErr != nil {
				return sysErr
			}
			eventIDs = append(eventIDs, sysEvID)
		}

		evInv, evErr := events.InsertTx(ctx, q, events.GroupInviteUpdated(inviteProto), nowMs)
		if evErr != nil {
			return evErr
		}
		evGrp, evErr := events.InsertTx(ctx, q, events.GroupUpdated(convProto), nowMs)
		if evErr != nil {
			return evErr
		}
		eventIDs = append(eventIDs, evInv.ID, evGrp.ID)
		return nil
	})
	if err != nil {
		return nil, toConnectError(err)
	}

	s.notifyEvents(eventIDs)
	if expired {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("group invite has expired"))
	}
	if enqueued {
		s.wakeControlOutbox()
	}

	return connect.NewResponse(&wicketv1.RespondGroupInviteResponse{
		Invite:       inviteProto,
		Conversation: convProto,
	}), nil
}

// PromoteGroupMember promotes an active member to admin and fans out MEMBER_PROMOTED.
func (s *Service) PromoteGroupMember(
	ctx context.Context,
	req *connect.Request[wicketv1.PromoteGroupMemberRequest],
) (*connect.Response[wicketv1.PromoteGroupMemberResponse], error) {
	convID := strings.TrimSpace(req.Msg.GetConversationId())
	peerPublicID := strings.TrimSpace(req.Msg.GetPeerId())
	if convID == "" || peerPublicID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("conversation_id and peer_id are required"))
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UnixMilli()
	var eventIDs []int64
	enqueued := false

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		conv, checkErr := requireActiveGroupAdminOrOwnerTx(ctx, q, convID)
		if checkErr != nil {
			return checkErr
		}

		members, memErr := q.ListGroupMembersWithDetails(ctx, conv.ID)
		if memErr != nil {
			return fmt.Errorf("list group members: %w", memErr)
		}
		target, found := findMemberByPeerPublicID(members, peerPublicID)
		if !found {
			return connect.NewError(connect.CodeNotFound, errors.New("member not found in group"))
		}
		if target.Role != RoleMember {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("member is already an owner or admin"))
		}
		targetKeyID := target.KeyID
		if targetKeyID == "" {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("member has no key_id"))
		}

		evTs, tsErr := nextLocalEventTimestampTx(ctx, q, conv, localKey.KeyID, nowMs)
		if tsErr != nil {
			return tsErr
		}
		evReq, signErr := s.signLocalGroupEvent(localKey, &wicketv1.DeliverGroupEventRequest{
			GroupId:         conv.PublicID,
			EventType:       EventMemberPromoted,
			ActorKeyId:      localKey.KeyID,
			TargetKeyId:     targetKeyID,
			TimestampUnixMs: evTs,
		})
		if signErr != nil {
			return signErr
		}
		if insErr := insertGroupEventFromReqTx(ctx, q, evReq, nowMs); insErr != nil {
			return insErr
		}

		convProto, folded, woke, settleIDs, foldErr := s.foldAndMaterializeTx(ctx, q, conv.ID, localKey.KeyID, nowMs)
		if foldErr != nil {
			return foldErr
		}
		eventIDs = append(eventIDs, settleIDs...)
		if woke {
			enqueued = true
		}

		if compactErr := s.compactGroupSnapshotIfNeededTx(ctx, q, conv.ID, localKey, nowMs); compactErr != nil {
			return compactErr
		}

		recipients := memberPeerIDs(members)
		if fanErr := s.enqueueGroupEventFanoutTx(ctx, q, evReq, recipients, nowMs); fanErr != nil {
			return fanErr
		}
		if len(recipients) > 0 {
			enqueued = true
		}

		if folded.AppliedEvents[evReq.GetEventId()] {
			label := memberDisplayLabel(target.DisplayName, target.BaseUrl)
			sysEvID, sysErr := insertSystemMessageTx(ctx, q, conv.ID, conv.PublicID, fmt.Sprintf("%s is now an admin", label), &wicketv1.SystemEvent{
				Type:         EventMemberPromoted,
				ActorIsSelf:  true,
				TargetPeerId: target.PeerPublicID,
			}, nowMs)
			if sysErr != nil {
				return sysErr
			}
			eventIDs = append(eventIDs, sysEvID)
		}

		ev, evErr := events.InsertTx(ctx, q, events.GroupUpdated(convProto), nowMs)
		if evErr != nil {
			return evErr
		}
		eventIDs = append(eventIDs, ev.ID)
		return nil
	})
	if err != nil {
		return nil, toConnectError(err)
	}

	s.notifyEvents(eventIDs)
	if enqueued {
		s.wakeControlOutbox()
	}

	return connect.NewResponse(&wicketv1.PromoteGroupMemberResponse{}), nil
}

// DemoteGroupAdmin demotes an active admin to member (owner-only) and fans out
// ADMIN_DEMOTED.
func (s *Service) DemoteGroupAdmin(
	ctx context.Context,
	req *connect.Request[wicketv1.DemoteGroupAdminRequest],
) (*connect.Response[wicketv1.DemoteGroupAdminResponse], error) {
	convID := strings.TrimSpace(req.Msg.GetConversationId())
	peerPublicID := strings.TrimSpace(req.Msg.GetPeerId())
	if convID == "" || peerPublicID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("conversation_id and peer_id are required"))
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UnixMilli()
	var eventIDs []int64
	enqueued := false

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		conv, checkErr := requireActiveGroupOwnerTx(ctx, q, convID)
		if checkErr != nil {
			return checkErr
		}

		members, memErr := q.ListGroupMembersWithDetails(ctx, conv.ID)
		if memErr != nil {
			return fmt.Errorf("list group members: %w", memErr)
		}
		target, found := findMemberByPeerPublicID(members, peerPublicID)
		if !found {
			return connect.NewError(connect.CodeNotFound, errors.New("member not found in group"))
		}
		if target.Role != RoleAdmin {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("only admins can be demoted"))
		}
		targetKeyID := target.KeyID
		if targetKeyID == "" {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("member has no key_id"))
		}

		evTs, tsErr := nextLocalEventTimestampTx(ctx, q, conv, localKey.KeyID, nowMs)
		if tsErr != nil {
			return tsErr
		}
		evReq, signErr := s.signLocalGroupEvent(localKey, &wicketv1.DeliverGroupEventRequest{
			GroupId:         conv.PublicID,
			EventType:       EventAdminDemoted,
			ActorKeyId:      localKey.KeyID,
			TargetKeyId:     targetKeyID,
			TimestampUnixMs: evTs,
		})
		if signErr != nil {
			return signErr
		}
		if insErr := insertGroupEventFromReqTx(ctx, q, evReq, nowMs); insErr != nil {
			return insErr
		}

		convProto, folded, woke, settleIDs, foldErr := s.foldAndMaterializeTx(ctx, q, conv.ID, localKey.KeyID, nowMs)
		if foldErr != nil {
			return foldErr
		}
		eventIDs = append(eventIDs, settleIDs...)
		if woke {
			enqueued = true
		}

		if compactErr := s.compactGroupSnapshotIfNeededTx(ctx, q, conv.ID, localKey, nowMs); compactErr != nil {
			return compactErr
		}

		recipients := memberPeerIDs(members)
		if fanErr := s.enqueueGroupEventFanoutTx(ctx, q, evReq, recipients, nowMs); fanErr != nil {
			return fanErr
		}
		if len(recipients) > 0 {
			enqueued = true
		}

		if folded.AppliedEvents[evReq.GetEventId()] {
			label := memberDisplayLabel(target.DisplayName, target.BaseUrl)
			sysEvID, sysErr := insertSystemMessageTx(ctx, q, conv.ID, conv.PublicID, fmt.Sprintf("%s is no longer an admin", label), &wicketv1.SystemEvent{
				Type:         EventAdminDemoted,
				ActorIsSelf:  true,
				TargetPeerId: target.PeerPublicID,
			}, nowMs)
			if sysErr != nil {
				return sysErr
			}
			eventIDs = append(eventIDs, sysEvID)
		}

		ev, evErr := events.InsertTx(ctx, q, events.GroupUpdated(convProto), nowMs)
		if evErr != nil {
			return evErr
		}
		eventIDs = append(eventIDs, ev.ID)
		return nil
	})
	if err != nil {
		return nil, toConnectError(err)
	}

	s.notifyEvents(eventIDs)
	if enqueued {
		s.wakeControlOutbox()
	}

	return connect.NewResponse(&wicketv1.DemoteGroupAdminResponse{}), nil
}

// StepDownGroupAdmin demotes the local server from admin to member if at least
// one other owner or admin remains, and fans out ADMIN_STEPPED_DOWN.
func (s *Service) StepDownGroupAdmin(
	ctx context.Context,
	req *connect.Request[wicketv1.StepDownGroupAdminRequest],
) (*connect.Response[wicketv1.StepDownGroupAdminResponse], error) {
	convID := strings.TrimSpace(req.Msg.GetConversationId())
	if convID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("conversation_id is required"))
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UnixMilli()
	var eventIDs []int64
	enqueued := false

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		conv, checkErr := requireActiveGroupMemberTx(ctx, q, convID)
		if checkErr != nil {
			return checkErr
		}
		if conv.OwnRole != RoleAdmin {
			if conv.OwnRole == RoleOwner {
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("group owner cannot step down as admin"))
			}
			return connect.NewError(connect.CodePermissionDenied, errors.New("only group admins can step down"))
		}

		members, memErr := q.ListGroupMembersWithDetails(ctx, conv.ID)
		if memErr != nil {
			return fmt.Errorf("list group members: %w", memErr)
		}
		otherAdminsOrOwners := 0
		for _, m := range members {
			if isAdminOrOwner(m.Role) {
				otherAdminsOrOwners++
			}
		}
		if otherAdminsOrOwners == 0 {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("cannot step down as the last admin"))
		}

		evTs, tsErr := nextLocalEventTimestampTx(ctx, q, conv, localKey.KeyID, nowMs)
		if tsErr != nil {
			return tsErr
		}
		evReq, signErr := s.signLocalGroupEvent(localKey, &wicketv1.DeliverGroupEventRequest{
			GroupId:         conv.PublicID,
			EventType:       EventAdminSteppedDown,
			ActorKeyId:      localKey.KeyID,
			TimestampUnixMs: evTs,
		})
		if signErr != nil {
			return signErr
		}
		if insErr := insertGroupEventFromReqTx(ctx, q, evReq, nowMs); insErr != nil {
			return insErr
		}

		convProto, folded, woke, settleIDs, foldErr := s.foldAndMaterializeTx(ctx, q, conv.ID, localKey.KeyID, nowMs)
		if foldErr != nil {
			return foldErr
		}
		eventIDs = append(eventIDs, settleIDs...)
		if woke {
			enqueued = true
		}

		if compactErr := s.compactGroupSnapshotIfNeededTx(ctx, q, conv.ID, localKey, nowMs); compactErr != nil {
			return compactErr
		}

		recipients := memberPeerIDs(members)
		if fanErr := s.enqueueGroupEventFanoutTx(ctx, q, evReq, recipients, nowMs); fanErr != nil {
			return fanErr
		}
		if len(recipients) > 0 {
			enqueued = true
		}

		if folded.AppliedEvents[evReq.GetEventId()] {
			sysEvID, sysErr := insertSystemMessageTx(ctx, q, conv.ID, conv.PublicID, "You stepped down as admin", &wicketv1.SystemEvent{
				Type:        EventAdminSteppedDown,
				ActorIsSelf: true,
			}, nowMs)
			if sysErr != nil {
				return sysErr
			}
			eventIDs = append(eventIDs, sysEvID)
		}

		ev, evErr := events.InsertTx(ctx, q, events.GroupUpdated(convProto), nowMs)
		if evErr != nil {
			return evErr
		}
		eventIDs = append(eventIDs, ev.ID)
		return nil
	})
	if err != nil {
		return nil, toConnectError(err)
	}

	s.notifyEvents(eventIDs)
	if enqueued {
		s.wakeControlOutbox()
	}

	return connect.NewResponse(&wicketv1.StepDownGroupAdminResponse{}), nil
}

// RemoveGroupMember removes an active member (only owner can remove admins;
// nobody can remove the owner) and fans out MEMBER_REMOVED to all previously
// active members (including the removed member).
func (s *Service) RemoveGroupMember(
	ctx context.Context,
	req *connect.Request[wicketv1.RemoveGroupMemberRequest],
) (*connect.Response[wicketv1.RemoveGroupMemberResponse], error) {
	convID := strings.TrimSpace(req.Msg.GetConversationId())
	peerPublicID := strings.TrimSpace(req.Msg.GetPeerId())
	if convID == "" || peerPublicID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("conversation_id and peer_id are required"))
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UnixMilli()
	var eventIDs []int64
	enqueued := false

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		conv, checkErr := requireActiveGroupAdminOrOwnerTx(ctx, q, convID)
		if checkErr != nil {
			return checkErr
		}

		members, memErr := q.ListGroupMembersWithDetails(ctx, conv.ID)
		if memErr != nil {
			return fmt.Errorf("list group members: %w", memErr)
		}
		target, found := findMemberByPeerPublicID(members, peerPublicID)
		if !found {
			return connect.NewError(connect.CodeNotFound, errors.New("member not found in group"))
		}
		if target.Role == RoleOwner {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("group owner cannot be removed"))
		}
		if target.Role == RoleAdmin && conv.OwnRole != RoleOwner {
			return connect.NewError(connect.CodePermissionDenied, errors.New("only the group owner can remove an admin"))
		}
		targetKeyID := target.KeyID
		if targetKeyID == "" {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("member has no key_id"))
		}

		// Capture all active members BEFORE fold so the removed peer also receives MEMBER_REMOVED.
		recipients := memberPeerIDs(members)

		evTs, tsErr := nextLocalEventTimestampTx(ctx, q, conv, localKey.KeyID, nowMs)
		if tsErr != nil {
			return tsErr
		}
		evReq, signErr := s.signLocalGroupEvent(localKey, &wicketv1.DeliverGroupEventRequest{
			GroupId:         conv.PublicID,
			EventType:       EventMemberRemoved,
			ActorKeyId:      localKey.KeyID,
			TargetKeyId:     targetKeyID,
			TimestampUnixMs: evTs,
		})
		if signErr != nil {
			return signErr
		}
		if insErr := insertGroupEventFromReqTx(ctx, q, evReq, nowMs); insErr != nil {
			return insErr
		}

		// Revoke any pending outgoing invites addressed to the removed peer so
		// they cannot rejoin with a pre-removal invite.
		pendingInvites, pendInvErr := q.ListPendingGroupInvitesByGroupAndInvitee(ctx, sqlcgen.ListPendingGroupInvitesByGroupAndInviteeParams{
			GroupID:      conv.PublicID,
			InviteeKeyID: targetKeyID,
		})
		if pendInvErr != nil {
			return fmt.Errorf("list pending invites for removed peer: %w", pendInvErr)
		}
		revokeEvents := make([]*wicketv1.DeliverGroupEventRequest, 0, len(pendingInvites))
		for _, pInv := range pendingInvites {
			updatedInv, updInvErr := q.UpdateGroupInviteStatus(ctx, sqlcgen.UpdateGroupInviteStatusParams{
				Status:    InviteStatusRevoked,
				UpdatedAt: nowMs,
				InviteID:  pInv.InviteID,
			})
			if updInvErr != nil {
				return fmt.Errorf("revoke pending invite for removed peer: %w", updInvErr)
			}
			if consErr := q.InsertGroupConsumedInvite(ctx, sqlcgen.InsertGroupConsumedInviteParams{
				GroupID:    conv.PublicID,
				InviteID:   pInv.InviteID,
				ExpiresAt:  sql.NullInt64{Int64: pInv.ExpiresAt, Valid: true},
				ConsumedAt: nowMs,
			}); consErr != nil {
				return fmt.Errorf("record revoked invite for removed peer: %w", consErr)
			}
			if delErr := q.DeleteControlOutboxByRPCTypeAndDedupeKey(ctx, sqlcgen.DeleteControlOutboxByRPCTypeAndDedupeKeyParams{
				RpcType:   controloutbox.RPCTypeDeliverGroupInvite,
				DedupeKey: pInv.InviteID,
			}); delErr != nil {
				return fmt.Errorf("delete queued group invite outbox row for removed peer: %w", delErr)
			}
			revTs, revTsErr := nextLocalEventTimestampTx(ctx, q, conv, localKey.KeyID, nowMs)
			if revTsErr != nil {
				return revTsErr
			}
			revReq, revSignErr := s.signLocalGroupEvent(localKey, &wicketv1.DeliverGroupEventRequest{
				GroupId:         conv.PublicID,
				EventType:       EventInviteRevoked,
				ActorKeyId:      localKey.KeyID,
				InviteId:        pInv.InviteID,
				TimestampUnixMs: revTs,
			})
			if revSignErr != nil {
				return revSignErr
			}
			if insRevErr := insertGroupEventFromReqTx(ctx, q, revReq, nowMs); insRevErr != nil {
				return insRevErr
			}
			revokeEvents = append(revokeEvents, revReq)
			evInv, evInvErr := events.InsertTx(ctx, q, events.GroupInviteUpdated(groupInviteRowToProto(updatedInv, nowMs)), nowMs)
			if evInvErr != nil {
				return evInvErr
			}
			eventIDs = append(eventIDs, evInv.ID)
		}

		convProto, folded, woke, settleIDs, foldErr := s.foldAndMaterializeTx(ctx, q, conv.ID, localKey.KeyID, nowMs)
		if foldErr != nil {
			return foldErr
		}
		eventIDs = append(eventIDs, settleIDs...)
		if woke {
			enqueued = true
		}

		if compactErr := s.compactGroupSnapshotIfNeededTx(ctx, q, conv.ID, localKey, nowMs); compactErr != nil {
			return compactErr
		}

		if fanErr := s.enqueueGroupEventFanoutTx(ctx, q, evReq, recipients, nowMs); fanErr != nil {
			return fanErr
		}
		for _, revReq := range revokeEvents {
			if fanErr := s.enqueueGroupEventFanoutTx(ctx, q, revReq, recipients, nowMs); fanErr != nil {
				return fanErr
			}
		}
		if len(recipients) > 0 {
			enqueued = true
		}

		if folded.AppliedEvents[evReq.GetEventId()] {
			label := memberDisplayLabel(target.DisplayName, target.BaseUrl)
			sysEvID, sysErr := insertSystemMessageTx(ctx, q, conv.ID, conv.PublicID, fmt.Sprintf("%s was removed", label), &wicketv1.SystemEvent{
				Type:         EventMemberRemoved,
				ActorIsSelf:  true,
				TargetPeerId: target.PeerPublicID,
			}, nowMs)
			if sysErr != nil {
				return sysErr
			}
			eventIDs = append(eventIDs, sysEvID)
		}

		ev, evErr := events.InsertTx(ctx, q, events.GroupUpdated(convProto), nowMs)
		if evErr != nil {
			return evErr
		}
		eventIDs = append(eventIDs, ev.ID)
		return nil
	})
	if err != nil {
		return nil, toConnectError(err)
	}

	s.notifyEvents(eventIDs)
	if enqueued {
		s.wakeControlOutbox()
	}

	return connect.NewResponse(&wicketv1.RemoveGroupMemberResponse{}), nil
}

// LeaveGroup removes the local server from a group (requiring a successor when
// leaving as the sole owner or last admin with remaining members) and fans out
// MEMBER_LEFT.
func (s *Service) LeaveGroup(
	ctx context.Context,
	req *connect.Request[wicketv1.LeaveGroupRequest],
) (*connect.Response[wicketv1.LeaveGroupResponse], error) {
	convID := strings.TrimSpace(req.Msg.GetConversationId())
	successorPeerID := strings.TrimSpace(req.Msg.GetSuccessorPeerId())
	if convID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("conversation_id is required"))
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UnixMilli()
	var eventIDs []int64
	enqueued := false

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		conv, checkErr := requireActiveGroupMemberTx(ctx, q, convID)
		if checkErr != nil {
			return checkErr
		}

		members, memErr := q.ListGroupMembersWithDetails(ctx, conv.ID)
		if memErr != nil {
			return fmt.Errorf("list group members: %w", memErr)
		}

		needSuccessor := len(members) > 0 && isAdminOrOwner(conv.OwnRole)

		var successorKeyID string
		if needSuccessor {
			if successorPeerID == "" {
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("departing owner or admin must nominate a successor before leaving"))
			}
			succ, found := findMemberByPeerPublicID(members, successorPeerID)
			if !found {
				return connect.NewError(connect.CodeNotFound, errors.New("successor is not an active member of this group"))
			}
			successorKeyID = succ.KeyID
			if successorKeyID == "" {
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("successor has no key_id"))
			}
		} else if successorPeerID != "" {
			succ, found := findMemberByPeerPublicID(members, successorPeerID)
			if !found {
				return connect.NewError(connect.CodeNotFound, errors.New("successor is not an active member of this group"))
			}
			successorKeyID = succ.KeyID
		}

		recipients := memberPeerIDs(members)

		evTs, tsErr := nextLocalEventTimestampTx(ctx, q, conv, localKey.KeyID, nowMs)
		if tsErr != nil {
			return tsErr
		}
		evReq, signErr := s.signLocalGroupEvent(localKey, &wicketv1.DeliverGroupEventRequest{
			GroupId:         conv.PublicID,
			EventType:       EventMemberLeft,
			ActorKeyId:      localKey.KeyID,
			SuccessorKeyId:  successorKeyID,
			TimestampUnixMs: evTs,
		})
		if signErr != nil {
			return signErr
		}
		if insErr := insertGroupEventFromReqTx(ctx, q, evReq, nowMs); insErr != nil {
			return insErr
		}

		convProto, folded, woke, settleIDs, foldErr := s.foldAndMaterializeTx(ctx, q, conv.ID, localKey.KeyID, nowMs)
		if foldErr != nil {
			return foldErr
		}
		eventIDs = append(eventIDs, settleIDs...)
		if woke {
			enqueued = true
		}

		if fanErr := s.enqueueGroupEventFanoutTx(ctx, q, evReq, recipients, nowMs); fanErr != nil {
			return fanErr
		}
		if len(recipients) > 0 {
			enqueued = true
		}

		if folded.AppliedEvents[evReq.GetEventId()] {
			sysEvID, sysErr := insertSystemMessageTx(ctx, q, conv.ID, conv.PublicID, "You left", &wicketv1.SystemEvent{
				Type:        EventMemberLeft,
				ActorIsSelf: true,
			}, nowMs)
			if sysErr != nil {
				return sysErr
			}
			eventIDs = append(eventIDs, sysEvID)
		}

		ev, evErr := events.InsertTx(ctx, q, events.GroupUpdated(convProto), nowMs)
		if evErr != nil {
			return evErr
		}
		eventIDs = append(eventIDs, ev.ID)
		return nil
	})
	if err != nil {
		return nil, toConnectError(err)
	}

	s.notifyEvents(eventIDs)
	if enqueued {
		s.wakeControlOutbox()
	}

	return connect.NewResponse(&wicketv1.LeaveGroupResponse{}), nil
}

func (s *Service) createAndEnqueueInviteTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	localKey sqlcgen.ServerKey,
	localDisplayName string,
	groupID string,
	groupName string,
	snap *wicketv1.GroupSnapshot,
	snapBytes []byte,
	targetPeer sqlcgen.Peer,
	targetKey sqlcgen.PeerKey,
	nowMs int64,
) (*wicketv1.GroupInvite, error) {
	if expErr := q.ExpireStalePendingGroupInvites(ctx, sqlcgen.ExpireStalePendingGroupInvitesParams{
		UpdatedAt: nowMs,
		ExpiresAt: nowMs,
	}); expErr != nil {
		return nil, fmt.Errorf("expire stale pending group invites: %w", expErr)
	}
	existingPending, pendErr := q.ListPendingGroupInvitesByGroupAndInvitee(ctx, sqlcgen.ListPendingGroupInvitesByGroupAndInviteeParams{
		GroupID:      groupID,
		InviteeKeyID: targetKey.KeyID,
	})
	if pendErr != nil {
		return nil, fmt.Errorf("check existing pending group invite: %w", pendErr)
	}
	if len(existingPending) > 0 {
		return nil, connect.NewError(connect.CodeAlreadyExists, errors.New("a pending invite already exists for this contact"))
	}

	inviteID := uuid.NewV7().String()
	expiresAtMs := nowMs + s.inviteTTL.Milliseconds()

	proof, err := peercrypto.SignGroupInviteProof(s.registry, &wicketv1.GroupInviteProof{
		InviteId:        inviteID,
		GroupId:         groupID,
		SuiteId:         localKey.SuiteID,
		InviterKeyId:    localKey.KeyID,
		InviteeBaseUrl:  targetPeer.BaseUrl,
		InviteeKeyId:    targetKey.KeyID,
		IssuedAtUnixMs:  nowMs,
		ExpiresAtUnixMs: expiresAtMs,
	}, localKey.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("sign group invite proof: %w", err)
	}
	proofBytes, err := proto.Marshal(proof)
	if err != nil {
		return nil, fmt.Errorf("marshal group invite proof: %w", err)
	}

	invRow, err := q.InsertGroupInvite(ctx, sqlcgen.InsertGroupInviteParams{
		InviteID:           inviteID,
		GroupID:            groupID,
		GroupName:          groupName,
		Direction:          inviteDirectionOutgoing,
		InviterBaseUrl:     s.publicURL,
		InviterDisplayName: localDisplayName,
		InviterKeyID:       localKey.KeyID,
		InviteeBaseUrl:     targetPeer.BaseUrl,
		InviteeDisplayName: targetPeer.DisplayName,
		InviteeKeyID:       targetKey.KeyID,
		Proof:              proofBytes,
		Snapshot:           snapBytes,
		Status:             InviteStatusPending,
		ExpiresAt:          expiresAtMs,
		CreatedAt:          nowMs,
		UpdatedAt:          nowMs,
	})
	if err != nil {
		return nil, fmt.Errorf("insert outgoing group invite: %w", err)
	}

	rpcPayload, err := proto.Marshal(&wicketv1.DeliverGroupInviteRequest{
		Proof:              proof,
		InviterBaseUrl:     s.publicURL,
		InviterDisplayName: localDisplayName,
		Snapshot:           snap,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal DeliverGroupInviteRequest: %w", err)
	}

	if _, err := controloutbox.EnqueueTx(
		ctx,
		q,
		controloutbox.RPCTypeDeliverGroupInvite,
		targetPeer.ID,
		inviteID,
		rpcPayload,
		nowMs,
		s.controlRetryWindow(),
	); err != nil {
		return nil, fmt.Errorf("enqueue DeliverGroupInvite: %w", err)
	}

	return groupInviteRowToProto(invRow, nowMs), nil
}

func foldConversationTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	conv sqlcgen.Conversation,
	ownKeyID string,
	fallbackLeftAtMs int64,
) (*FoldedState, error) {
	if len(conv.BaseSnapshot) == 0 {
		return nil, errors.New("group conversation has no base_snapshot")
	}

	var baseSnap wicketv1.GroupSnapshot
	if unmErr := unmarshalDiscardUnknown(conv.BaseSnapshot, &baseSnap); unmErr != nil {
		return nil, fmt.Errorf("unmarshal base_snapshot: %w", unmErr)
	}

	evRows, err := q.ListGroupEventsByGroupID(ctx, conv.PublicID)
	if err != nil {
		return nil, fmt.Errorf("list group events: %w", err)
	}

	if conv.LeftAt.Valid {
		fallbackLeftAtMs = conv.LeftAt.Int64
	}
	folded, err := Fold(&baseSnap, evRows, ownKeyID, fallbackLeftAtMs)
	if err != nil {
		return nil, fmt.Errorf("fold group state: %w", err)
	}
	return folded, nil
}

func groupRosterStateTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	conv sqlcgen.Conversation,
	members []sqlcgen.ListGroupMembersWithDetailsRow,
	ownKeyID string,
	checkKeyID string,
	nowMs int64,
) (size int, containsCheck bool, err error) {
	if len(conv.BaseSnapshot) > 0 {
		folded, foldErr := foldConversationTx(ctx, q, conv, ownKeyID, nowMs)
		if foldErr != nil {
			return 0, false, foldErr
		}
		_, containsCheck = folded.Roster[checkKeyID]
		return len(folded.Roster), containsCheck, nil
	}

	pending, pendErr := q.ListGroupPendingPeersByConversationID(ctx, conv.ID)
	if pendErr != nil {
		return 0, false, fmt.Errorf("list group pending peers: %w", pendErr)
	}
	keys := make(map[string]struct{}, 1+len(members)+len(pending))
	keys[ownKeyID] = struct{}{}
	for _, m := range members {
		if m.KeyID != "" {
			keys[m.KeyID] = struct{}{}
		}
	}
	for _, p := range pending {
		if p.ExpectedKeyID != "" {
			keys[p.ExpectedKeyID] = struct{}{}
		}
	}
	_, containsCheck = keys[checkKeyID]
	return len(keys), containsCheck, nil
}

func (s *Service) foldAndMaterializeTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	convID int64,
	ownKeyID string,
	nowMs int64,
) (*wicketv1.Conversation, *FoldedState, bool, []int64, error) {
	conv, err := q.GetConversationByID(ctx, convID)
	if err != nil {
		return nil, nil, false, nil, fmt.Errorf("reload group conversation: %w", err)
	}

	folded, err := foldConversationTx(ctx, q, conv, ownKeyID, nowMs)
	if err != nil {
		return nil, nil, false, nil, err
	}

	var leftAt sql.NullInt64
	if folded.LeftAtUnixMs > 0 {
		leftAt = sql.NullInt64{Int64: folded.LeftAtUnixMs, Valid: true}
	}

	updatedConv, err := q.UpdateGroupConversationState(ctx, sqlcgen.UpdateGroupConversationStateParams{
		Name:      folded.Name,
		OwnRole:   folded.OwnRole,
		LeftAt:    leftAt,
		UpdatedAt: nowMs,
		ID:        conv.ID,
	})
	if err != nil {
		return nil, nil, false, nil, fmt.Errorf("update group conversation state: %w", err)
	}

	existingMembers, err := q.ListGroupMembersWithDetails(ctx, conv.ID)
	if err != nil {
		return nil, nil, false, nil, fmt.Errorf("list existing group members: %w", err)
	}
	existingPeerIDs := make(map[int64]struct{}, len(existingMembers))
	for _, em := range existingMembers {
		existingPeerIDs[em.PeerID] = struct{}{}
	}

	desiredPeerIDs := make(map[int64]struct{}, len(folded.Roster))
	desiredPendingKeyIDs := make(map[string]struct{})
	enqueuedVerify := false

	// Sort roster by key_id for deterministic peer insertion order.
	sortedMembers := make([]*FoldedMember, 0, len(folded.Roster))
	for _, m := range folded.Roster {
		if m.KeyID == ownKeyID {
			continue
		}
		sortedMembers = append(sortedMembers, m)
	}
	slices.SortFunc(sortedMembers, func(a, b *FoldedMember) int {
		return cmp.Compare(a.KeyID, b.KeyID)
	})

	allowPending := !updatedConv.LeftAt.Valid
	for _, m := range sortedMembers {
		peerID, pendingKeyID, queued, peerErr := s.ensureRosterPeerTx(ctx, q, conv.ID, m, allowPending, nowMs)
		if peerErr != nil {
			return nil, nil, false, nil, peerErr
		}
		if queued {
			enqueuedVerify = true
		}
		if pendingKeyID != "" {
			desiredPendingKeyIDs[pendingKeyID] = struct{}{}
			continue
		}
		if peerID == 0 {
			// Mismatched key_id for an already-pinned base_url: ignored per trust boundary.
			continue
		}
		desiredPeerIDs[peerID] = struct{}{}
		if err := q.UpsertConversationMemberRole(ctx, sqlcgen.UpsertConversationMemberRoleParams{
			ConversationID: conv.ID,
			PeerID:         peerID,
			Role:           m.Role,
			CreatedAt:      nowMs,
		}); err != nil {
			return nil, nil, false, nil, fmt.Errorf("upsert conversation member role: %w", err)
		}
	}

	var settleEventIDs []int64
	if updatedConv.LeftAt.Valid {
		if err := q.DeleteOutboxByConversation(ctx, conv.ID); err != nil {
			return nil, nil, false, nil, fmt.Errorf("delete group outbox rows on leave: %w", err)
		}
		evIDs, settleErr := settlePendingDeliveriesTx(ctx, q, conv.ID, conv.PublicID, nil, "You are no longer a member of this group.", nowMs)
		if settleErr != nil {
			return nil, nil, false, nil, settleErr
		}
		settleEventIDs = append(settleEventIDs, evIDs...)
		if err := pruneControlOutboxForGroupTx(ctx, q, conv.PublicID); err != nil {
			return nil, nil, false, nil, err
		}
	}

	for existingPeerID := range existingPeerIDs {
		if _, keep := desiredPeerIDs[existingPeerID]; !keep {
			if err := q.DeleteConversationMember(ctx, sqlcgen.DeleteConversationMemberParams{
				ConversationID: conv.ID,
				PeerID:         existingPeerID,
			}); err != nil {
				return nil, nil, false, nil, fmt.Errorf("delete departed conversation member: %w", err)
			}
			if !updatedConv.LeftAt.Valid {
				if err := q.DeleteOutboxByConversationAndPeer(ctx, sqlcgen.DeleteOutboxByConversationAndPeerParams{
					PeerID:         existingPeerID,
					ConversationID: conv.ID,
				}); err != nil {
					return nil, nil, false, nil, fmt.Errorf("delete departed peer outbox rows: %w", err)
				}
				pid := existingPeerID
				evIDs, settleErr := settlePendingDeliveriesTx(ctx, q, conv.ID, conv.PublicID, &pid, "No active recipients remain.", nowMs)
				if settleErr != nil {
					return nil, nil, false, nil, settleErr
				}
				settleEventIDs = append(settleEventIDs, evIDs...)
				if err := pruneControlOutboxForGroupPeerTx(ctx, q, conv.PublicID, existingPeerID); err != nil {
					return nil, nil, false, nil, err
				}
			}
		}
	}

	existingPending, pendErr := q.ListGroupPendingPeersByConversationID(ctx, conv.ID)
	if pendErr != nil {
		return nil, nil, false, nil, fmt.Errorf("list existing group pending peers: %w", pendErr)
	}
	for _, ep := range existingPending {
		if _, keep := desiredPendingKeyIDs[ep.ExpectedKeyID]; !keep {
			if delErr := q.DeleteGroupPendingPeer(ctx, sqlcgen.DeleteGroupPendingPeerParams{
				ConversationID: conv.ID,
				ExpectedKeyID:  ep.ExpectedKeyID,
			}); delErr != nil {
				return nil, nil, false, nil, fmt.Errorf("delete stale group pending peer: %w", delErr)
			}
		}
	}

	memberCount := len(desiredPeerIDs)
	if !updatedConv.LeftAt.Valid {
		memberCount++
	}

	convProto := &wicketv1.Conversation{
		Id:              updatedConv.PublicID,
		Kind:            updatedConv.Kind,
		Name:            updatedConv.Name,
		OwnRole:         updatedConv.OwnRole,
		MemberCount:     int32(memberCount), //nolint:gosec // bounded by MaxGroupMembers
		UpdatedAtUnixMs: updatedConv.UpdatedAt,
	}
	if updatedConv.LeftAt.Valid {
		convProto.LeftAtUnixMs = updatedConv.LeftAt.Int64
	}

	return convProto, folded, enqueuedVerify, settleEventIDs, nil
}

func settlePendingDeliveriesTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	convID int64,
	convPublicID string,
	peerID *int64,
	emptyErrMsg string,
	nowMs int64,
) ([]int64, error) {
	var msgIDs []int64
	var err error
	if peerID == nil {
		msgIDs, err = q.ListPendingMessageIDsByConversation(ctx, convID)
		if err != nil {
			return nil, fmt.Errorf("list pending group message IDs: %w", err)
		}
		if len(msgIDs) == 0 {
			return nil, nil
		}
		if err = q.DeletePendingMessageDeliveriesByConversation(ctx, convID); err != nil {
			return nil, fmt.Errorf("delete pending group message deliveries: %w", err)
		}
	} else {
		msgIDs, err = q.ListPendingMessageIDsByConversationAndPeer(ctx, sqlcgen.ListPendingMessageIDsByConversationAndPeerParams{
			ConversationID: convID,
			PeerID:         *peerID,
		})
		if err != nil {
			return nil, fmt.Errorf("list pending peer message IDs: %w", err)
		}
		if len(msgIDs) == 0 {
			return nil, nil
		}
		if err = q.DeletePendingMessageDeliveriesByConversationAndPeer(ctx, sqlcgen.DeletePendingMessageDeliveriesByConversationAndPeerParams{
			PeerID:         *peerID,
			ConversationID: convID,
		}); err != nil {
			return nil, fmt.Errorf("delete pending peer message deliveries: %w", err)
		}
	}

	var eventIDs []int64
	for _, msgID := range msgIDs {
		msgRow, lookupErr := q.GetMessageByID(ctx, msgID)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				continue
			}
			return nil, fmt.Errorf("load message %d for delivery settlement: %w", msgID, lookupErr)
		}
		if msgRow.Status != "pending" {
			continue
		}

		counts, countErr := q.CountMessageDeliveriesByStatus(ctx, msgID)
		if countErr != nil {
			return nil, fmt.Errorf("count message deliveries for %d: %w", msgID, countErr)
		}

		var aggStatus string
		var aggProto wicketv1.MessageStatus
		var aggErr string
		switch {
		case counts.PendingCount > 0:
			aggStatus = "pending"
			aggProto = wicketv1.MessageStatus_MESSAGE_STATUS_PENDING
			aggErr = ""
		case counts.FailedCount > 0 || counts.DeliveredCount == 0:
			aggStatus = "failed"
			aggProto = wicketv1.MessageStatus_MESSAGE_STATUS_FAILED
			aggErr = cmp.Or(msgRow.ErrorMessage, emptyErrMsg)
		default:
			aggStatus = "sent"
			aggProto = wicketv1.MessageStatus_MESSAGE_STATUS_SENT
			aggErr = ""
		}

		statusChanged := msgRow.Status != aggStatus
		if statusChanged {
			if _, updErr := q.UpdatePendingMessageStatus(ctx, sqlcgen.UpdatePendingMessageStatusParams{
				Status:       aggStatus,
				ErrorMessage: aggErr,
				UpdatedAt:    nowMs,
				ID:           msgID,
			}); updErr != nil {
				if errors.Is(updErr, sql.ErrNoRows) {
					statusChanged = false
				} else {
					return nil, fmt.Errorf("update settled group message %d status: %w", msgID, updErr)
				}
			}
		}

		evDeliv, evErr := events.InsertTx(
			ctx,
			q,
			events.MessageDeliveryChanged(
				msgRow.PublicID,
				convPublicID,
				aggProto,
				int32(counts.DeliveredCount), //nolint:gosec // group member count is bounded by 50
				int32(counts.PendingCount),   //nolint:gosec // group member count is bounded by 50
				int32(counts.FailedCount),    //nolint:gosec // group member count is bounded by 50
			),
			nowMs,
		)
		if evErr != nil {
			return nil, evErr
		}
		eventIDs = append(eventIDs, evDeliv.ID)

		if statusChanged {
			evStatus, stErr := events.InsertTx(
				ctx,
				q,
				events.MessageStatusChanged(msgRow.PublicID, convPublicID, aggProto, aggErr),
				nowMs,
			)
			if stErr != nil {
				return nil, stErr
			}
			eventIDs = append(eventIDs, evStatus.ID)
		}
	}
	return eventIDs, nil
}

func pruneControlOutboxForGroupTx(ctx context.Context, q *sqlcgen.Queries, groupID string) error {
	rows, err := q.ListGroupControlOutbox(ctx)
	if err != nil {
		return fmt.Errorf("list group control outbox rows: %w", err)
	}
	return pruneMatchingControlOutboxTx(ctx, q, rows, groupID, true)
}

func pruneControlOutboxForGroupPeerTx(ctx context.Context, q *sqlcgen.Queries, groupID string, peerID int64) error {
	rows, err := q.ListControlOutboxByPeerID(ctx, peerID)
	if err != nil {
		return fmt.Errorf("list peer control outbox rows: %w", err)
	}
	return pruneMatchingControlOutboxTx(ctx, q, rows, groupID, false)
}

func pruneMatchingControlOutboxTx(ctx context.Context, q *sqlcgen.Queries, rows []sqlcgen.ControlOutbox, groupID string, localLeave bool) error {
	for _, row := range rows {
		var shouldDelete bool
		switch row.RpcType {
		case controloutbox.RPCTypeDeliverGroupInvite:
			var req wicketv1.DeliverGroupInviteRequest
			if unmarshalDiscardUnknown(row.Payload, &req) == nil && req.GetProof().GetGroupId() == groupID {
				shouldDelete = true
			}
		case controloutbox.RPCTypeDeliverGroupEvent:
			var req wicketv1.DeliverGroupEventRequest
			if unmarshalDiscardUnknown(row.Payload, &req) == nil && req.GetGroupId() == groupID {
				if localLeave {
					shouldDelete = req.GetEventType() != EventMemberLeft
				} else {
					shouldDelete = req.GetEventType() != EventMemberRemoved &&
						req.GetEventType() != EventInviteRevoked &&
						req.GetEventType() != EventMemberLeft
				}
			}
		}
		if !shouldDelete {
			continue
		}
		if err := q.DeleteControlOutboxByID(ctx, row.ID); err != nil {
			return fmt.Errorf("delete stale control outbox row %d: %w", row.ID, err)
		}
	}
	return nil
}

func insertSystemMessageTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	convID int64,
	convPublicID string,
	body string,
	sysEvent *wicketv1.SystemEvent,
	nowMs int64,
) (int64, error) {
	sysEventJSON, err := events.EncodeSystemEvent(sysEvent)
	if err != nil {
		return 0, err
	}
	msgRow, err := q.InsertSystemMessage(ctx, sqlcgen.InsertSystemMessageParams{
		PublicID:        uuid.NewV7().String(),
		ConversationID:  convID,
		Body:            body,
		CreatedAt:       nowMs,
		UpdatedAt:       nowMs,
		SystemEventJson: sysEventJSON,
	})
	if err != nil {
		return 0, fmt.Errorf("insert system message: %w", err)
	}
	if touchErr := q.TouchConversation(ctx, sqlcgen.TouchConversationParams{
		UpdatedAt: nowMs,
		ID:        convID,
	}); touchErr != nil {
		return 0, fmt.Errorf("touch group conversation for system message: %w", touchErr)
	}
	protoMsg := &wicketv1.Message{
		Id:              msgRow.PublicID,
		ConversationId:  convPublicID,
		Direction:       wicketv1.MessageDirection_MESSAGE_DIRECTION_INCOMING,
		ContentType:     msgRow.ContentType,
		Body:            msgRow.Body,
		Status:          wicketv1.MessageStatus_MESSAGE_STATUS_RECEIVED,
		CreatedAtUnixMs: msgRow.CreatedAt,
		IsSystem:        true,
		SystemEvent:     sysEvent,
	}
	ev, evErr := events.InsertTx(ctx, q, events.MessageCreated(protoMsg), nowMs)
	if evErr != nil {
		return 0, evErr
	}
	return ev.ID, nil
}

func memberDisplayLabel(displayName, baseURL string) string {
	return cmp.Or(strings.TrimSpace(displayName), strings.TrimSpace(baseURL), "A member")
}

// ensureRosterPeerTx resolves a remote FoldedMember to a verified local peer_id
// or records it in group_pending_peers until GetServerKey proof-of-possession
// succeeds. It never inserts unverified entries into peers or overwrites an
// existing verified peer (or a 1-on-1 contact's display_name).
func (s *Service) ensureRosterPeerTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	convID int64,
	m *FoldedMember,
	allowPending bool,
	nowMs int64,
) (peerID int64, pendingKeyID string, queuedPending bool, err error) {
	if pk, lookupErr := q.GetPeerWithKeyByKeyID(ctx, m.KeyID); lookupErr == nil {
		if pk.IsContact == 0 && m.DisplayName != "" && pk.DisplayName == "" {
			if updErr := q.UpdateGroupPeerDisplayName(ctx, sqlcgen.UpdateGroupPeerDisplayNameParams{
				DisplayName: m.DisplayName,
				UpdatedAt:   nowMs,
				ID:          pk.PeerID,
			}); updErr != nil {
				return 0, "", false, fmt.Errorf("update group peer display name: %w", updErr)
			}
		}
		return pk.PeerID, "", false, nil
	} else if !errors.Is(lookupErr, sql.ErrNoRows) {
		return 0, "", false, fmt.Errorf("lookup peer by key_id: %w", lookupErr)
	}

	if !allowPending {
		return 0, "", false, nil
	}

	normURL, normErr := peerclient.NormalizeBaseURL(m.BaseURL)
	if normErr != nil {
		return 0, "", false, nil //nolint:nilerr // invalid remote roster base_url is skipped rather than aborting fold
	}

	// Never overwrite an existing verified peer pinned to a different key.
	if _, lookupErr := q.GetPeerByBaseURL(ctx, normURL); lookupErr == nil {
		return 0, "", false, nil
	} else if !errors.Is(lookupErr, sql.ErrNoRows) {
		return 0, "", false, fmt.Errorf("lookup peer by base_url: %w", lookupErr)
	}

	if _, lookupErr := q.GetGroupPendingPeer(ctx, sqlcgen.GetGroupPendingPeerParams{
		ConversationID: convID,
		ExpectedKeyID:  m.KeyID,
	}); lookupErr == nil {
		return 0, m.KeyID, false, nil
	} else if !errors.Is(lookupErr, sql.ErrNoRows) {
		return 0, "", false, fmt.Errorf("lookup group pending peer: %w", lookupErr)
	}

	if _, insErr := q.UpsertGroupPendingPeer(ctx, sqlcgen.UpsertGroupPendingPeerParams{
		ConversationID: convID,
		ExpectedKeyID:  m.KeyID,
		BaseUrl:        normURL,
		DisplayName:    nameutil.SanitizeTruncate(m.DisplayName),
		NextAttemptAt:  nowMs,
		CreatedAt:      nowMs,
	}); insErr != nil {
		return 0, "", false, fmt.Errorf("upsert group pending peer: %w", insErr)
	}
	return 0, m.KeyID, true, nil
}

// materializePromotedPeerTx is invoked by controloutbox.Worker inside the
// promotion transaction once a group_pending_peers row has verified its key.
func (s *Service) materializePromotedPeerTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	convID int64,
	peerID int64,
	_ string,
	nowMs int64,
) ([]int64, bool, error) {
	conv, err := q.GetConversationByID(ctx, convID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("load conversation for promoted peer: %w", err)
	}
	if conv.Kind != "group" || conv.LeftAt.Valid {
		return nil, false, nil
	}

	localKey, err := q.GetActiveServerKey(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("load active server key for promoted peer: %w", err)
	}

	beforeMembers, err := q.ListGroupMembersWithDetails(ctx, conv.ID)
	if err != nil {
		return nil, false, fmt.Errorf("list members before promoted peer fold: %w", err)
	}
	wasMember := slices.ContainsFunc(beforeMembers, func(m sqlcgen.ListGroupMembersWithDetailsRow) bool {
		return m.PeerID == peerID
	})

	convProto, _, wakeOutbox, settleIDs, foldErr := s.foldAndMaterializeTx(ctx, q, conv.ID, localKey.KeyID, nowMs)
	if foldErr != nil {
		return nil, false, foldErr
	}

	eventIDs := make([]int64, 0, 1+len(settleIDs))
	eventIDs = append(eventIDs, settleIDs...)
	if !wasMember {
		afterMembers, afterErr := q.ListGroupMembersWithDetails(ctx, conv.ID)
		if afterErr != nil {
			return nil, false, fmt.Errorf("list members after promoted peer fold: %w", afterErr)
		}
		isNowMember := slices.ContainsFunc(afterMembers, func(m sqlcgen.ListGroupMembersWithDetailsRow) bool {
			return m.PeerID == peerID
		})
		if isNowMember {
			enqueued, enqErr := s.enqueueOwnJoinEventIfActiveTx(ctx, q, conv.PublicID, localKey.KeyID, peerID, nowMs)
			if enqErr != nil {
				return nil, false, enqErr
			}
			if enqueued {
				wakeOutbox = true
			}
		}
	}

	ev, evErr := events.InsertTx(ctx, q, events.GroupUpdated(convProto), nowMs)
	if evErr != nil {
		return nil, false, evErr
	}
	eventIDs = append(eventIDs, ev.ID)
	return eventIDs, wakeOutbox, nil
}

func (s *Service) enqueueOwnJoinEventIfActiveTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	groupID string,
	ownKeyID string,
	peerID int64,
	nowMs int64,
) (bool, error) {
	evRows, err := q.ListGroupEventsByGroupID(ctx, groupID)
	if err != nil {
		return false, fmt.Errorf("list group events for own join: %w", err)
	}
	var latestJoin *sqlcgen.GroupEvent
	for i := len(evRows) - 1; i >= 0; i-- {
		if evRows[i].EventType == EventMemberJoined && evRows[i].ActorKeyID == ownKeyID {
			latestJoin = &evRows[i]
			break
		}
	}
	if latestJoin == nil || len(latestJoin.InviteProof) == 0 {
		return false, nil
	}
	var proof wicketv1.GroupInviteProof
	if unmErr := unmarshalDiscardUnknown(latestJoin.InviteProof, &proof); unmErr != nil || proof.GetExpiresAtUnixMs() <= nowMs {
		return false, nil //nolint:nilerr // malformed or expired stored invite proof simply skips re-fanout
	}
	joinReq := &wicketv1.DeliverGroupEventRequest{
		EventId:           latestJoin.EventID,
		GroupId:           latestJoin.GroupID,
		EventType:         latestJoin.EventType,
		ActorKeyId:        latestJoin.ActorKeyID,
		TargetKeyId:       latestJoin.TargetKeyID,
		TargetBaseUrl:     latestJoin.TargetBaseUrl,
		TargetDisplayName: latestJoin.TargetDisplayName,
		GroupName:         latestJoin.GroupName,
		SuccessorKeyId:    latestJoin.SuccessorKeyID,
		InviteProof:       &proof,
		TimestampUnixMs:   latestJoin.TimestampUnixMs,
		EventSignature:    latestJoin.EventSignature,
		InviteId:          latestJoin.InviteID,
	}
	if latestJoin.EventType == EventMemberJoined {
		joinReq.InviteId = ""
	}
	if err := s.enqueueGroupEventFanoutTx(ctx, q, joinReq, []int64{peerID}, nowMs); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Service) buildSignedSnapshotTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	conv sqlcgen.Conversation,
	localKey sqlcgen.ServerKey,
	localDisplayName string,
	nowMs int64,
) (*wicketv1.GroupSnapshot, error) {
	return s.buildSignedSnapshotWithCutoffTx(ctx, q, conv, localKey, localDisplayName, nowMs, false)
}

func (s *Service) buildSignedSnapshotWithCutoffTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	conv sqlcgen.Conversation,
	localKey sqlcgen.ServerKey,
	localDisplayName string,
	nowMs int64,
	advanceSnapshotAt bool,
) (*wicketv1.GroupSnapshot, error) {
	members, err := q.ListGroupMembersWithDetails(ctx, conv.ID)
	if err != nil {
		return nil, fmt.Errorf("list group members for snapshot: %w", err)
	}
	membersByKeyID := make(map[string]sqlcgen.ListGroupMembersWithDetailsRow, len(members))
	for _, m := range members {
		if m.KeyID != "" {
			membersByKeyID[m.KeyID] = m
		}
	}

	groupName := conv.Name
	var roster []*wicketv1.GroupMemberRef
	var prevSnapshotHash string
	var baseIncluded []string
	snapshotAtMs := nowMs

	if len(conv.BaseSnapshot) > 0 {
		var curSnap wicketv1.GroupSnapshot
		if unmErr := unmarshalDiscardUnknown(conv.BaseSnapshot, &curSnap); unmErr == nil {
			prevSnapshotHash = cmp.Or(conv.BaseSnapshotHash, curSnap.GetSnapshotHash())
			baseIncluded = curSnap.GetIncludedEventIds()
			if !advanceSnapshotAt && curSnap.GetSnapshotAtUnixMs() > 0 {
				snapshotAtMs = curSnap.GetSnapshotAtUnixMs()
			}
		}

		folded, foldErr := foldConversationTx(ctx, q, conv, localKey.KeyID, nowMs)
		if foldErr != nil {
			return nil, foldErr
		}
		groupName = folded.Name

		ownRole := conv.OwnRole
		if self, ok := folded.Roster[localKey.KeyID]; ok {
			ownRole = self.Role
		}
		roster = make([]*wicketv1.GroupMemberRef, 0, len(folded.Roster))
		roster = append(roster, &wicketv1.GroupMemberRef{
			BaseUrl:     s.publicURL,
			DisplayName: localDisplayName,
			KeyId:       localKey.KeyID,
			Role:        ownRole,
		})

		remotes := make([]*FoldedMember, 0, len(folded.Roster))
		for _, m := range folded.Roster {
			if m.KeyID == localKey.KeyID || m.KeyID == "" {
				continue
			}
			remotes = append(remotes, m)
		}
		slices.SortFunc(remotes, func(a, b *FoldedMember) int {
			return cmp.Compare(a.KeyID, b.KeyID)
		})
		for _, m := range remotes {
			baseURL := m.BaseURL
			displayName := m.DisplayName
			if verified, ok := membersByKeyID[m.KeyID]; ok {
				baseURL = cmp.Or(verified.BaseUrl, baseURL)
				displayName = cmp.Or(verified.DisplayName, displayName)
			}
			roster = append(roster, &wicketv1.GroupMemberRef{
				BaseUrl:     baseURL,
				DisplayName: displayName,
				KeyId:       m.KeyID,
				Role:        m.Role,
			})
		}
	} else {
		roster = make([]*wicketv1.GroupMemberRef, 0, len(members)+1)
		roster = append(roster, &wicketv1.GroupMemberRef{
			BaseUrl:     s.publicURL,
			DisplayName: localDisplayName,
			KeyId:       localKey.KeyID,
			Role:        conv.OwnRole,
		})
		for _, m := range members {
			if m.KeyID == "" {
				continue
			}
			roster = append(roster, &wicketv1.GroupMemberRef{
				BaseUrl:     m.BaseUrl,
				DisplayName: m.DisplayName,
				KeyId:       m.KeyID,
				Role:        m.Role,
			})
		}
	}

	recentIDs, evErr := q.ListRecentGroupEventIDsByGroupID(ctx, sqlcgen.ListRecentGroupEventIDsByGroupIDParams{
		GroupID: conv.PublicID,
		Limit:   peercrypto.MaxSnapshotIncludedEventIDs,
	})
	if evErr != nil {
		return nil, fmt.Errorf("list recent group event IDs: %w", evErr)
	}
	included := make([]string, 0, peercrypto.MaxSnapshotIncludedEventIDs)
	seenIncluded := make(map[string]struct{}, peercrypto.MaxSnapshotIncludedEventIDs)
	for _, id := range recentIDs {
		if id == "" {
			continue
		}
		if _, dup := seenIncluded[id]; dup {
			continue
		}
		seenIncluded[id] = struct{}{}
		included = append(included, id)
		if len(included) >= peercrypto.MaxSnapshotIncludedEventIDs {
			break
		}
	}
	if len(included) < peercrypto.MaxSnapshotIncludedEventIDs && len(baseIncluded) > 0 {
		for _, id := range baseIncluded {
			if id == "" {
				continue
			}
			if _, dup := seenIncluded[id]; dup {
				continue
			}
			seenIncluded[id] = struct{}{}
			included = append(included, id)
			if len(included) >= peercrypto.MaxSnapshotIncludedEventIDs {
				break
			}
		}
	}
	slices.Sort(included)

	consumed, err := q.ListUnexpiredConsumedInviteIDs(ctx, sqlcgen.ListUnexpiredConsumedInviteIDsParams{
		GroupID:   conv.PublicID,
		ExpiresAt: sql.NullInt64{Int64: nowMs, Valid: true},
	})
	if err != nil {
		return nil, fmt.Errorf("list unexpired consumed invites: %w", err)
	}

	return peercrypto.SignGroupSnapshot(s.registry, &wicketv1.GroupSnapshot{
		GroupId:           conv.PublicID,
		GroupName:         groupName,
		SnapshotAtUnixMs:  snapshotAtMs,
		SuiteId:           localKey.SuiteID,
		SignerKeyId:       localKey.KeyID,
		Roster:            roster,
		IncludedEventIds:  included,
		ConsumedInviteIds: consumed,
		PrevSnapshotHash:  prevSnapshotHash,
	}, localKey.PrivateKey)
}

func (s *Service) compactGroupSnapshotIfNeededTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	convID int64,
	localKey sqlcgen.ServerKey,
	nowMs int64,
) error {
	conv, err := q.GetConversationByID(ctx, convID)
	if err != nil {
		return fmt.Errorf("reload group conversation for compaction: %w", err)
	}
	if conv.LeftAt.Valid || !isAdminOrOwner(conv.OwnRole) {
		return nil
	}
	count, err := q.CountGroupEventsByGroupID(ctx, conv.PublicID)
	if err != nil {
		return fmt.Errorf("count group events: %w", err)
	}
	if count < CompactionEventThreshold {
		return nil
	}

	maxTs, err := q.GetMaxGroupEventTimestampByGroupID(ctx, conv.PublicID)
	if err != nil {
		return fmt.Errorf("get max group event timestamp: %w", err)
	}
	snapAt := max(nowMs, maxTs)

	var localDisplayName string
	if ident, idErr := q.GetServerIdentity(ctx); idErr == nil {
		localDisplayName = nameutil.SanitizeTruncate(ident.DisplayName)
	} else if !errors.Is(idErr, sql.ErrNoRows) {
		return fmt.Errorf("load server identity for compaction: %w", idErr)
	}

	snap, err := s.buildSignedSnapshotWithCutoffTx(ctx, q, conv, localKey, localDisplayName, snapAt, true)
	if err != nil {
		return fmt.Errorf("build compacted snapshot: %w", err)
	}
	snapBytes, err := proto.Marshal(snap)
	if err != nil {
		return fmt.Errorf("marshal compacted snapshot: %w", err)
	}
	if updErr := q.UpdateGroupBaseSnapshot(ctx, sqlcgen.UpdateGroupBaseSnapshotParams{
		BaseSnapshot:     snapBytes,
		BaseSnapshotHash: snap.GetSnapshotHash(),
		UpdatedAt:        nowMs,
		ID:               conv.ID,
	}); updErr != nil {
		return fmt.Errorf("store compacted base_snapshot: %w", updErr)
	}

	if delErr := q.DeleteGroupEventsBeforeTimestamp(ctx, sqlcgen.DeleteGroupEventsBeforeTimestampParams{
		GroupID:         conv.PublicID,
		TimestampUnixMs: snapAt,
	}); delErr != nil {
		return fmt.Errorf("prune old group events before snapshot: %w", delErr)
	}
	for _, id := range snap.GetIncludedEventIds() {
		if id == "" {
			continue
		}
		if delErr := q.DeleteGroupEventByGroupAndEventID(ctx, sqlcgen.DeleteGroupEventByGroupAndEventIDParams{
			GroupID: conv.PublicID,
			EventID: id,
		}); delErr != nil {
			return fmt.Errorf("prune compacted group event %q: %w", id, delErr)
		}
	}
	return nil
}

func nextLocalEventTimestampTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	conv sqlcgen.Conversation,
	actorKeyID string,
	nowMs int64,
) (int64, error) {
	ts := nowMs
	if len(conv.BaseSnapshot) > 0 {
		var baseSnap wicketv1.GroupSnapshot
		if unmarshalDiscardUnknown(conv.BaseSnapshot, &baseSnap) == nil && baseSnap.GetSnapshotAtUnixMs() >= ts {
			ts = baseSnap.GetSnapshotAtUnixMs() + 1
		}
	}
	lastTs, err := q.GetLatestGroupEventTimestampByActor(ctx, sqlcgen.GetLatestGroupEventTimestampByActorParams{
		GroupID:    conv.PublicID,
		ActorKeyID: actorKeyID,
	})
	if err != nil {
		return 0, fmt.Errorf("lookup latest local event timestamp: %w", err)
	}
	if lastTs >= ts {
		return lastTs + 1, nil
	}
	return ts, nil
}

func (s *Service) signLocalGroupEvent(localKey sqlcgen.ServerKey, ev *wicketv1.DeliverGroupEventRequest) (*wicketv1.DeliverGroupEventRequest, error) {
	signed, err := peercrypto.SignGroupEvent(s.registry, localKey.SuiteID, localKey.PrivateKey, ev)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("sign group event: %w", err))
	}
	return signed, nil
}

func (s *Service) enqueueGroupEventFanoutTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	evReq *wicketv1.DeliverGroupEventRequest,
	peerIDs []int64,
	nowMs int64,
) error {
	if len(peerIDs) == 0 {
		return nil
	}
	payload, err := proto.Marshal(evReq)
	if err != nil {
		return fmt.Errorf("marshal DeliverGroupEventRequest: %w", err)
	}
	for _, peerID := range peerIDs {
		if _, err := controloutbox.EnqueueTx(
			ctx,
			q,
			controloutbox.RPCTypeDeliverGroupEvent,
			peerID,
			evReq.GetEventId(),
			payload,
			nowMs,
			s.controlRetryWindow(),
		); err != nil {
			return fmt.Errorf("enqueue DeliverGroupEvent for peer %d: %w", peerID, err)
		}
	}
	return nil
}

func insertGroupEventFromReqTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	evReq *wicketv1.DeliverGroupEventRequest,
	receivedAtMs int64,
) error {
	var proofBytes []byte
	var inviteID string
	if evReq.GetEventType() == EventMemberJoined && evReq.GetInviteProof() != nil {
		var err error
		proofBytes, err = proto.Marshal(evReq.GetInviteProof())
		if err != nil {
			return fmt.Errorf("marshal invite_proof: %w", err)
		}
		inviteID = evReq.GetInviteProof().GetInviteId()
	} else if evReq.GetEventType() == EventInviteRevoked {
		inviteID = evReq.GetInviteId()
	}

	_, err := q.InsertGroupEvent(ctx, sqlcgen.InsertGroupEventParams{
		EventID:           evReq.GetEventId(),
		GroupID:           evReq.GetGroupId(),
		EventType:         evReq.GetEventType(),
		ActorKeyID:        evReq.GetActorKeyId(),
		TargetKeyID:       evReq.GetTargetKeyId(),
		TargetBaseUrl:     evReq.GetTargetBaseUrl(),
		TargetDisplayName: evReq.GetTargetDisplayName(),
		GroupName:         evReq.GetGroupName(),
		SuccessorKeyID:    evReq.GetSuccessorKeyId(),
		InviteID:          inviteID,
		InviteProof:       proofBytes,
		EventSignature:    evReq.GetEventSignature(),
		TimestampUnixMs:   evReq.GetTimestampUnixMs(),
		ReceivedAt:        receivedAtMs,
	})
	return err
}

func requireActiveGroupMemberTx(ctx context.Context, q *sqlcgen.Queries, convPublicID string) (sqlcgen.Conversation, error) {
	conv, err := q.GetConversationByPublicID(ctx, convPublicID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return sqlcgen.Conversation{}, connect.NewError(connect.CodeNotFound, errors.New("group conversation not found"))
		}
		return sqlcgen.Conversation{}, fmt.Errorf("lookup group conversation: %w", err)
	}
	if conv.Kind != "group" {
		return sqlcgen.Conversation{}, connect.NewError(connect.CodeInvalidArgument, errors.New("conversation is not a group"))
	}
	if conv.LeftAt.Valid {
		return sqlcgen.Conversation{}, connect.NewError(connect.CodeFailedPrecondition, errors.New("you are no longer a member of this group"))
	}
	return conv, nil
}

func requireActiveGroupAdminOrOwnerTx(ctx context.Context, q *sqlcgen.Queries, convPublicID string) (sqlcgen.Conversation, error) {
	conv, err := requireActiveGroupMemberTx(ctx, q, convPublicID)
	if err != nil {
		return sqlcgen.Conversation{}, err
	}
	if !isAdminOrOwner(conv.OwnRole) {
		return sqlcgen.Conversation{}, connect.NewError(connect.CodePermissionDenied, errors.New("only group owners or admins can perform this action"))
	}
	return conv, nil
}

func requireActiveGroupOwnerTx(ctx context.Context, q *sqlcgen.Queries, convPublicID string) (sqlcgen.Conversation, error) {
	conv, err := requireActiveGroupMemberTx(ctx, q, convPublicID)
	if err != nil {
		return sqlcgen.Conversation{}, err
	}
	if conv.OwnRole != RoleOwner {
		return sqlcgen.Conversation{}, connect.NewError(connect.CodePermissionDenied, errors.New("only the group owner can perform this action"))
	}
	return conv, nil
}

func findMemberByPeerPublicID(members []sqlcgen.ListGroupMembersWithDetailsRow, peerPublicID string) (sqlcgen.ListGroupMembersWithDetailsRow, bool) {
	for _, m := range members {
		if m.PeerPublicID == peerPublicID {
			return m, true
		}
	}
	return sqlcgen.ListGroupMembersWithDetailsRow{}, false
}

func memberPeerIDs(members []sqlcgen.ListGroupMembersWithDetailsRow) []int64 {
	ids := make([]int64, 0, len(members))
	for _, m := range members {
		ids = append(ids, m.PeerID)
	}
	return ids
}

func groupInviteRowToProto(row sqlcgen.GroupInvite, nowMs int64) *wicketv1.GroupInvite {
	status := row.Status
	if status == InviteStatusPending && row.ExpiresAt <= nowMs {
		status = InviteStatusExpired
	}
	out := &wicketv1.GroupInvite{
		InviteId:           row.InviteID,
		GroupId:            row.GroupID,
		GroupName:          nameutil.SanitizeTruncate(row.GroupName),
		Direction:          row.Direction,
		InviterDisplayName: row.InviterDisplayName,
		InviterBaseUrl:     row.InviterBaseUrl,
		InviteeDisplayName: row.InviteeDisplayName,
		InviteeBaseUrl:     row.InviteeBaseUrl,
		Status:             status,
		CreatedAtUnixMs:    row.CreatedAt,
		ExpiresAtUnixMs:    row.ExpiresAt,
	}

	var snap wicketv1.GroupSnapshot
	if len(row.Snapshot) > 0 && unmarshalDiscardUnknown(row.Snapshot, &snap) == nil {
		out.MemberCount = int32(len(snap.GetRoster())) //nolint:gosec // bounded by MaxGroupMembers
		out.Roster = make([]*wicketv1.GroupMember, 0, len(snap.GetRoster()))
		for _, m := range snap.GetRoster() {
			out.Roster = append(out.Roster, &wicketv1.GroupMember{
				DisplayName: nameutil.SanitizeTruncate(m.GetDisplayName()),
				BaseUrl:     m.GetBaseUrl(),
				KeyId:       m.GetKeyId(),
				Role:        m.GetRole(),
			})
		}
	}

	return out
}

func (s *Service) loadActiveServerKey(ctx context.Context) (sqlcgen.ServerKey, error) {
	key, err := s.store.Reader().GetActiveServerKey(ctx)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return sqlcgen.ServerKey{}, connect.NewError(connect.CodeFailedPrecondition, errors.New("server signing key is not initialized"))
		}
		return sqlcgen.ServerKey{}, connect.NewError(connect.CodeInternal, fmt.Errorf("load active server key: %w", err))
	}
	return key, nil
}

func (s *Service) loadLocalDisplayName(ctx context.Context) (string, error) {
	ident, err := s.store.Reader().GetServerIdentity(ctx)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return "", connect.NewError(connect.CodeInternal, fmt.Errorf("load server identity: %w", err))
	}
	return nameutil.SanitizeTruncate(ident.DisplayName), nil
}

func (s *Service) controlRetryWindow() time.Duration {
	if s.controlOutbox != nil {
		return s.controlOutbox.MaxRetryWindow()
	}
	return controloutbox.DefaultMaxRetryWindow
}

func (s *Service) wakeControlOutbox() {
	if s.controlOutbox != nil {
		s.controlOutbox.Wake()
	}
}

func (s *Service) notifyEvents(ids []int64) {
	for _, id := range ids {
		s.store.Broker().Notify(id)
	}
}

func toConnectError(err error) error {
	if _, ok := errors.AsType[*connect.Error](err); ok {
		return err
	}
	return connect.NewError(connect.CodeInternal, err)
}
