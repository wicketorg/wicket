package group

import (
	"bytes"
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

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/atrest"
	"github.com/wicketorg/wicket/internal/controloutbox"
	"github.com/wicketorg/wicket/internal/edge"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/messaging"
	"github.com/wicketorg/wicket/internal/nameutil"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/peertransport"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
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

	// PeerAuth optionally overrides the inbound peer authentication boundary.
	// When nil, NewService constructs one from Coder, ControlOutbox,
	// PeerKeyLimiter, IsOwnAudience, and Now.
	PeerAuth *peertransport.Authenticator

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
	peerAuth          *peertransport.Authenticator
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

	peerAuth := cfg.PeerAuth
	if peerAuth == nil {
		var promoter peertransport.PendingPeerPromoter
		if cfg.ControlOutbox != nil {
			promoter = cfg.ControlOutbox
		}
		peerAuth, err = peertransport.NewAuthenticator(peertransport.AuthenticatorConfig{
			Store:          st,
			Coder:          coder,
			PeerKeyLimiter: cfg.PeerKeyLimiter,
			Promoter:       promoter,
			IsOwnAudience:  cfg.IsOwnAudience,
			Now:            nowFn,
		})
		if err != nil {
			return nil, fmt.Errorf("initialize peer authenticator: %w", err)
		}
	}

	s := &Service{
		store:             st,
		publicURL:         publicURL,
		inviteTTL:         inviteTTL,
		registry:          registry,
		coder:             coder,
		peerClient:        pc,
		controlOutbox:     cfg.ControlOutbox,
		peerAuth:          peerAuth,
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
	req *wicketv1.CreateGroupRequest,
) (*wicketv1.CreateGroupResponse, error) {
	groupID, err := parseOptionalUUID(req.GetGroupId(), "group_id")
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err.Error())
	}

	encryptedName := req.GetEncryptedName()
	if err = peercrypto.ValidateEncryptedName(encryptedName); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err.Error())
	}

	type inviteeInit struct {
		inviteID string
		metaKey  *wicketv1.EncryptedPayload
	}
	inviteeInits := make(map[string]inviteeInit, len(req.GetEncryptedMetadataKeys()))
	seenInviteIDs := make(map[string]struct{}, len(req.GetEncryptedMetadataKeys()))
	for _, entry := range req.GetEncryptedMetadataKeys() {
		if entry == nil {
			continue
		}
		cid := strings.TrimSpace(entry.GetContactId())
		if cid == "" {
			continue
		}
		var invID string
		if entry.GetInviteId() != "" {
			invID, err = parseOptionalUUID(entry.GetInviteId(), "invite_id")
			if err != nil {
				return nil, connect.NewError(connect.CodeInvalidArgument, err.Error())
			}
			if _, dup := seenInviteIDs[invID]; dup {
				return nil, connect.NewError(connect.CodeInvalidArgument, "duplicate invite_id in encrypted_metadata_keys")
			}
			seenInviteIDs[invID] = struct{}{}
		}
		metaKey := entry.GetEncryptedMetadataKey()
		if metaKey != nil {
			if valErr := peercrypto.ValidateEncryptedPayload(metaKey, peercrypto.CipherSuiteSKDist); valErr != nil {
				return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Sprintf("invalid encrypted_metadata_key: %v", valErr))
			}
		}
		inviteeInits[cid] = inviteeInit{
			inviteID: invID,
			metaKey:  metaKey,
		}
	}

	uniqueContactIDs := make([]string, 0, len(req.GetContactIds()))
	seen := make(map[string]struct{}, len(req.GetContactIds()))
	for _, raw := range req.GetContactIds() {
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
		return nil, connect.Errorf(connect.CodeInvalidArgument, "group cannot exceed %d members", MaxGroupMembers)
	}
	for _, cid := range uniqueContactIDs {
		init, ok := inviteeInits[cid]
		if !ok || init.metaKey == nil {
			return nil, connect.Errorf(connect.CodeInvalidArgument, "encrypted_metadata_key is required for contact %q", cid)
		}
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

	initialSnap, err := peercrypto.SignGroupSnapshot(s.registry, &wicketv1.GroupSnapshot{
		GroupId:          groupID,
		EncryptedName:    encryptedName,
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
		return nil, connect.Errorf(connect.CodeInternal, "sign initial group snapshot: %v", err).WithCause(err)
	}
	snapBytes, err := proto.Marshal(initialSnap)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "marshal initial group snapshot: %v", err).WithCause(err)
	}
	snapCT, snapNonce, err := s.store.EncryptConversationBaseSnapshot(groupID, snapBytes)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "encrypt initial group snapshot: %v", err).WithCause(err)
	}

	var convProto *wicketv1.Conversation
	var eventIDs []int64
	enqueued := false

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		if _, dupErr := q.GetConversationByPublicID(ctx, groupID); dupErr == nil {
			return connect.NewError(connect.CodeAlreadyExists, "group_id already exists")
		} else if !errors.Is(dupErr, sql.ErrNoRows) {
			return fmt.Errorf("check duplicate group_id: %w", dupErr)
		}

		type contactTarget struct {
			peer sqlcgen.Peer
			key  sqlcgen.PeerKey
		}
		targets := make([]contactTarget, 0, len(uniqueContactIDs))
		for _, contactID := range uniqueContactIDs {
			p, lookupErr := q.GetPeerByPublicID(ctx, contactID)
			if lookupErr != nil {
				if errors.Is(lookupErr, sql.ErrNoRows) {
					return connect.Errorf(connect.CodeNotFound, "contact %q not found", contactID)
				}
				return fmt.Errorf("lookup contact %q: %w", contactID, lookupErr)
			}
			if p.IsContact == 0 {
				return connect.Errorf(connect.CodeFailedPrecondition, "peer %q is not a verified 1-on-1 contact", contactID)
			}
			key, keysErr := peertransport.ResolveActivePeerKey(ctx, q, p.ID)
			if keysErr != nil {
				if errors.Is(keysErr, sql.ErrNoRows) {
					return connect.Errorf(connect.CodeFailedPrecondition, "contact %q has no verified signing key", contactID)
				}
				return fmt.Errorf("resolve active key for contact %q: %w", contactID, keysErr)
			}
			targets = append(targets, contactTarget{peer: p, key: key})
		}

		conv, insErr := q.InsertGroupConversation(ctx, sqlcgen.InsertGroupConversationParams{
			PublicID:               groupID,
			EncryptedName:          encryptedName,
			OwnRole:                RoleOwner,
			BaseSnapshotCiphertext: snapCT,
			BaseSnapshotNonce:      snapNonce,
			BaseSnapshotHash:       initialSnap.GetSnapshotHash(),
			LeftAt:                 sql.NullInt64{},
			CreatedAt:              nowMs,
			UpdatedAt:              nowMs,
		})
		if insErr != nil {
			return fmt.Errorf("insert group conversation: %w", insErr)
		}

		for _, target := range targets {
			init := inviteeInits[target.peer.PublicID]
			invProto, expEventIDs, invErr := s.createAndEnqueueInviteTx(ctx, q, localKey, localDisplayName, groupID, init.inviteID, encryptedName, init.metaKey, initialSnap, snapBytes, target.peer, target.key, nowMs)
			if invErr != nil {
				return invErr
			}
			eventIDs = append(eventIDs, expEventIDs...)
			ev, evErr := events.InsertTx(ctx, s.store, q, events.GroupInviteUpdated(invProto), nowMs)
			if evErr != nil {
				return evErr
			}
			eventIDs = append(eventIDs, ev.ID)
			enqueued = true
		}

		convProto = &wicketv1.Conversation{
			Id:              conv.PublicID,
			Kind:            conv.Kind,
			EncryptedName:   conv.EncryptedName,
			OwnRole:         conv.OwnRole,
			MemberCount:     1,
			UpdatedAtUnixMs: conv.UpdatedAt,
		}
		ev, evErr := events.InsertTx(ctx, s.store, q, events.GroupUpdated(convProto), nowMs)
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

	return &wicketv1.CreateGroupResponse{
		Conversation: convProto,
	}, nil
}

// ListGroupMembers returns the group's members with the local owner first (when active).
func (s *Service) ListGroupMembers(
	ctx context.Context,
	req *wicketv1.ListGroupMembersRequest,
) (*wicketv1.ListGroupMembersResponse, error) {
	convID := strings.TrimSpace(req.GetConversationId())
	if convID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "conversation_id is required")
	}

	conv, err := s.store.Reader().GetConversationByPublicID(ctx, convID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeNotFound, "conversation not found")
		}
		return nil, connect.Errorf(connect.CodeInternal, "lookup conversation: %v", err).WithCause(err)
	}
	if conv.Kind != "group" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "conversation is not a group")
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
		return nil, connect.Errorf(connect.CodeInternal, "list group members: %v", err).WithCause(err)
	}
	nowMs := s.now().UnixMilli()
	peerKeysByPeer, err := peertransport.LoadAllValidPeerServerKeys(ctx, s.store.Reader(), nowMs)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "load peer keys: %v", err).WithCause(err)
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
			PublicKey:      localKey.PublicKey,
			SuiteId:        localKey.SuiteID,
			ServerKeys: []*wicketv1.PeerServerKey{{
				SuiteId:   localKey.SuiteID,
				KeyId:     localKey.KeyID,
				PublicKey: localKey.PublicKey,
			}},
		})
	}
	for _, r := range rows {
		displayName, decErr := s.store.DecryptPeerDisplayName(r.BaseUrlBlindIndex, r.DisplayNameCiphertext, r.DisplayNameNonce)
		if decErr != nil {
			if errors.Is(decErr, atrest.ErrDecryptFailed) {
				s.logger.Error("at-rest decrypt failed; skipping group member row",
					"table", "peers",
					"row_id", r.PeerPublicID,
					"atrest_decrypt_error_total", 1,
					"error", decErr,
				)
				continue
			}
			return nil, connect.Errorf(connect.CodeInternal, "decrypt group member display_name: %v", decErr).WithCause(decErr)
		}
		baseURL, decErr := s.store.DecryptPeerBaseURL(r.BaseUrlBlindIndex, r.BaseUrlCiphertext, r.BaseUrlNonce)
		if decErr != nil {
			if errors.Is(decErr, atrest.ErrDecryptFailed) {
				s.logger.Error("at-rest decrypt failed; skipping group member row",
					"table", "peers",
					"row_id", r.PeerPublicID,
					"atrest_decrypt_error_total", 1,
					"error", decErr,
				)
				continue
			}
			return nil, connect.Errorf(connect.CodeInternal, "decrypt group member base_url: %v", decErr).WithCause(decErr)
		}
		members = append(members, &wicketv1.GroupMember{
			PeerId:              r.PeerPublicID,
			DisplayName:         displayName,
			BaseUrl:             baseURL,
			KeyId:               r.KeyID,
			Role:                r.Role,
			IsSelf:              false,
			IsContact:           r.IsContact == 1,
			KeyVerified:         true,
			ConsecutiveFailures: int32(r.ConsecutiveFailures), //nolint:gosec // bounded failure counter
			JoinedAtUnixMs:      r.JoinedAt,
			IsBlocked:           r.IsBlocked == 1,
			PublicKey:           r.PublicKey,
			SuiteId:             r.SuiteID,
			ServerKeys:          peerKeysByPeer[r.PeerID],
		})
	}

	return &wicketv1.ListGroupMembersResponse{
		Members: members,
	}, nil
}

// RenameGroup renames a group as an active admin and fans out GROUP_RENAMED.
func (s *Service) RenameGroup(
	ctx context.Context,
	req *wicketv1.RenameGroupRequest,
) (*wicketv1.RenameGroupResponse, error) {
	convID := strings.TrimSpace(req.GetConversationId())
	if convID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "conversation_id is required")
	}
	encryptedName := req.GetEncryptedName()
	if err := peercrypto.ValidateEncryptedName(encryptedName); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err.Error())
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

		evTs, tsErr := nextLocalEventTimestampTx(ctx, s.store, q, conv, localKey.KeyID, nowMs)
		if tsErr != nil {
			return tsErr
		}
		evReq, signErr := s.signLocalGroupEvent(localKey, &wicketv1.DeliverGroupEventRequest{
			GroupId:         conv.PublicID,
			EventType:       EventGroupRenamed,
			ActorKeyId:      localKey.KeyID,
			EncryptedName:   encryptedName,
			TimestampUnixMs: evTs,
		})
		if signErr != nil {
			return signErr
		}
		if insErr := s.insertGroupEventFromReqTx(ctx, q, evReq, nowMs); insErr != nil {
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
			sysEvID, sysErr := insertSystemMessageTx(ctx, s.store, q, conv.ID, conv.PublicID, &wicketv1.SystemEvent{
				Type:             EventGroupRenamed,
				ActorIsSelf:      true,
				EncryptedNewName: encryptedName,
			}, nowMs)
			if sysErr != nil {
				return sysErr
			}
			eventIDs = append(eventIDs, sysEvID)
		}

		ev, evErr := events.InsertTx(ctx, s.store, q, events.GroupUpdated(convProto), nowMs)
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

	return &wicketv1.RenameGroupResponse{
		Conversation: convProto,
	}, nil
}

// InviteToGroup signs a fresh GroupInviteProof and GroupSnapshot for a 1-on-1
// contact and enqueues DeliverGroupInvite via control_outbox.
func (s *Service) InviteToGroup(
	ctx context.Context,
	req *wicketv1.InviteToGroupRequest,
) (*wicketv1.InviteToGroupResponse, error) {
	convID := strings.TrimSpace(req.GetConversationId())
	contactID := strings.TrimSpace(req.GetContactId())
	if convID == "" || contactID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "conversation_id and contact_id are required")
	}
	inviteID, err := parseOptionalUUID(req.GetInviteId(), "invite_id")
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err.Error())
	}
	if valErr := peercrypto.ValidateEncryptedPayload(req.GetEncryptedMetadataKey(), peercrypto.CipherSuiteSKDist); valErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Sprintf("invalid encrypted_metadata_key: %v", valErr))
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
	var eventIDs []int64

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		conv, checkErr := requireActiveGroupAdminOrOwnerTx(ctx, q, convID)
		if checkErr != nil {
			return checkErr
		}

		targetPeer, lookupErr := q.GetPeerByPublicID(ctx, contactID)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, "contact not found")
			}
			return fmt.Errorf("lookup contact: %w", lookupErr)
		}
		if targetPeer.IsContact == 0 {
			return connect.NewError(connect.CodeFailedPrecondition, "only verified 1-on-1 contacts can be invited")
		}
		targetKey, keysErr := peertransport.ResolveActivePeerKey(ctx, q, targetPeer.ID)
		if keysErr != nil {
			if errors.Is(keysErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeFailedPrecondition, "contact has no verified signing key")
			}
			return fmt.Errorf("resolve active contact key: %w", keysErr)
		}

		members, memErr := q.ListGroupMembersWithDetails(ctx, conv.ID)
		if memErr != nil {
			return fmt.Errorf("list group members: %w", memErr)
		}
		for _, m := range members {
			if m.PeerID == targetPeer.ID {
				return connect.NewError(connect.CodeFailedPrecondition, "contact is already a member of this group")
			}
		}
		rosterSize, alreadyInRoster, sizeErr := groupRosterStateTx(ctx, s.store, q, conv, members, localKey.KeyID, targetKey.KeyID, nowMs)
		if sizeErr != nil {
			return sizeErr
		}
		if alreadyInRoster {
			return connect.NewError(connect.CodeFailedPrecondition, "contact is already a member of this group")
		}
		if rosterSize >= MaxGroupMembers {
			return connect.Errorf(connect.CodeFailedPrecondition, "group has reached the %d-member limit", MaxGroupMembers)
		}

		snap, snapErr := s.buildSignedSnapshotTx(ctx, q, conv, localKey, localDisplayName, nowMs)
		if snapErr != nil {
			return snapErr
		}
		snapBytes, marshalErr := proto.Marshal(snap)
		if marshalErr != nil {
			return fmt.Errorf("marshal group snapshot: %w", marshalErr)
		}

		var expEventIDs []int64
		var invErr error
		inviteProto, expEventIDs, invErr = s.createAndEnqueueInviteTx(ctx, q, localKey, localDisplayName, conv.PublicID, inviteID, conv.EncryptedName, req.GetEncryptedMetadataKey(), snap, snapBytes, targetPeer, targetKey, nowMs)
		if invErr != nil {
			return invErr
		}
		eventIDs = append(eventIDs, expEventIDs...)

		ev, evErr := events.InsertTx(ctx, s.store, q, events.GroupInviteUpdated(inviteProto), nowMs)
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
	s.wakeControlOutbox()

	return &wicketv1.InviteToGroupResponse{
		Invite: inviteProto,
	}, nil
}

// ListGroupInvites returns all stored incoming and outgoing group invites.
func (s *Service) ListGroupInvites(
	ctx context.Context,
	_ *wicketv1.ListGroupInvitesRequest,
) (*wicketv1.ListGroupInvitesResponse, error) {
	rows, err := s.store.Reader().ListGroupInvites(ctx)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "list group invites: %v", err).WithCause(err)
	}

	nowMs := s.now().UnixMilli()
	hasExpired := false
	for _, r := range rows {
		if r.Status == InviteStatusPending && r.ExpiresAt <= nowMs {
			hasExpired = true
			break
		}
	}
	if hasExpired {
		var expEventIDs []int64
		if txErr := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
			var expErr error
			expEventIDs, expErr = s.expireStalePendingGroupInvitesTx(ctx, q, nowMs)
			return expErr
		}); txErr != nil {
			return nil, connect.Errorf(connect.CodeInternal, "expire stale pending group invites: %v", txErr).WithCause(txErr)
		}
		s.notifyEvents(expEventIDs)
		rows, err = s.store.Reader().ListGroupInvites(ctx)
		if err != nil {
			return nil, connect.Errorf(connect.CodeInternal, "reload group invites: %v", err).WithCause(err)
		}
	}

	invites := make([]*wicketv1.GroupInvite, 0, len(rows))
	for _, r := range rows {
		invProto, protoErr := s.groupInviteRowToProto(r, nowMs)
		if protoErr != nil {
			if errors.Is(protoErr, atrest.ErrDecryptFailed) {
				s.logger.Error("at-rest decrypt failed; skipping group invite row",
					"table", "group_invites",
					"row_id", r.InviteID,
					"atrest_decrypt_error_total", 1,
					"error", protoErr,
				)
				continue
			}
			return nil, connect.Errorf(connect.CodeInternal, "decrypt group invite: %v", protoErr).WithCause(protoErr)
		}
		invites = append(invites, invProto)
	}

	return &wicketv1.ListGroupInvitesResponse{
		Invites: invites,
	}, nil
}

func transitionGroupInviteTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	inv sqlcgen.GroupInvite,
	toStatus string,
	nowMs int64,
) (sqlcgen.GroupInvite, error) {
	if !CanTransitionGroupInvite(inv.Direction, inv.Status, toStatus) {
		return sqlcgen.GroupInvite{}, connect.Errorf(
			connect.CodeFailedPrecondition,
			"invalid group invite transition %s -> %s for %s invite",
			inv.Status,
			toStatus,
			inv.Direction,
		)
	}
	return q.UpdateGroupInviteStatus(ctx, sqlcgen.UpdateGroupInviteStatusParams{
		Status:    toStatus,
		UpdatedAt: nowMs,
		InviteID:  inv.InviteID,
	})
}

func (s *Service) expireStalePendingGroupInvitesTx(ctx context.Context, q *sqlcgen.Queries, nowMs int64) ([]int64, error) {
	expiredRows, err := q.ListExpiredPendingGroupInvites(ctx, nowMs)
	if err != nil {
		return nil, fmt.Errorf("list expired pending group invites: %w", err)
	}
	if len(expiredRows) == 0 {
		return nil, nil
	}
	if err := q.ExpireStalePendingGroupInvites(ctx, sqlcgen.ExpireStalePendingGroupInvitesParams{
		UpdatedAt: nowMs,
		ExpiresAt: nowMs,
	}); err != nil {
		return nil, fmt.Errorf("expire stale pending group invites: %w", err)
	}
	eventIDs := make([]int64, 0, len(expiredRows))
	for _, row := range expiredRows {
		row.Status = InviteStatusExpired
		row.UpdatedAt = nowMs
		invProto, protoErr := s.groupInviteRowToProto(row, nowMs)
		if protoErr != nil {
			if errors.Is(protoErr, atrest.ErrDecryptFailed) {
				s.logger.Error("at-rest decrypt failed; skipping expired group invite SSE event",
					"table", "group_invites",
					"row_id", row.InviteID,
					"atrest_decrypt_error_total", 1,
					"error", protoErr,
				)
				continue
			}
			return nil, protoErr
		}
		ev, evErr := events.InsertTx(ctx, s.store, q, events.GroupInviteUpdated(invProto), nowMs)
		if evErr != nil {
			return nil, evErr
		}
		eventIDs = append(eventIDs, ev.ID)
	}
	return eventIDs, nil
}

// RevokeGroupInvite marks a pending outgoing group invite as revoked (owner or
// admin only), records it as consumed, and fans out INVITE_REVOKED.
func (s *Service) RevokeGroupInvite(
	ctx context.Context,
	req *wicketv1.RevokeGroupInviteRequest,
) (*wicketv1.RevokeGroupInviteResponse, error) {
	inviteID := strings.TrimSpace(req.GetInviteId())
	if inviteID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "invite_id is required")
	}

	localKey, err := s.loadActiveServerKey(ctx)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UnixMilli()
	var inviteProto *wicketv1.GroupInvite
	var eventIDs []int64
	expired := false
	enqueued := false

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		inv, lookupErr := q.GetGroupInviteByInviteID(ctx, inviteID)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, "group invite not found")
			}
			return fmt.Errorf("lookup group invite: %w", lookupErr)
		}
		if inv.Direction != inviteDirectionOutgoing {
			return connect.NewError(connect.CodeFailedPrecondition, "only outgoing group invites can be revoked")
		}
		if inv.Status != InviteStatusPending {
			return connect.Errorf(connect.CodeFailedPrecondition, "group invite is already %s", inv.Status)
		}

		conv, checkErr := requireActiveGroupAdminOrOwnerTx(ctx, q, inv.GroupID)
		if checkErr != nil {
			return checkErr
		}

		if inv.ExpiresAt <= nowMs {
			updated, expErr := transitionGroupInviteTx(ctx, q, inv, InviteStatusExpired, nowMs)
			if expErr != nil {
				return fmt.Errorf("mark invite expired: %w", expErr)
			}
			expProto, protoErr := s.groupInviteRowToProto(updated, nowMs)
			if protoErr != nil {
				return protoErr
			}
			ev, evErr := events.InsertTx(ctx, s.store, q, events.GroupInviteUpdated(expProto), nowMs)
			if evErr != nil {
				return evErr
			}
			eventIDs = append(eventIDs, ev.ID)
			expired = true
			return nil
		}

		updatedInv, updErr := transitionGroupInviteTx(ctx, q, inv, InviteStatusRevoked, nowMs)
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

		evTs, tsErr := nextLocalEventTimestampTx(ctx, s.store, q, conv, localKey.KeyID, nowMs)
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
		if insErr := s.insertGroupEventFromReqTx(ctx, q, evReq, nowMs); insErr != nil {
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

		var protoErr error
		inviteProto, protoErr = s.groupInviteRowToProto(updatedInv, nowMs)
		if protoErr != nil {
			return protoErr
		}
		evInv, evErr := events.InsertTx(ctx, s.store, q, events.GroupInviteUpdated(inviteProto), nowMs)
		if evErr != nil {
			return evErr
		}
		evGrp, evErr := events.InsertTx(ctx, s.store, q, events.GroupUpdated(convProto), nowMs)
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
		return nil, connect.NewError(connect.CodeFailedPrecondition, "group invite has expired")
	}
	if enqueued {
		s.wakeControlOutbox()
	}

	return &wicketv1.RevokeGroupInviteResponse{
		Invite: inviteProto,
	}, nil
}

// SetPeerBlocked blocks or unblocks a group-only peer. 1-on-1 contacts must be
// removed with RemoveContact instead.
func (s *Service) SetPeerBlocked(
	ctx context.Context,
	req *wicketv1.SetPeerBlockedRequest,
) (*wicketv1.SetPeerBlockedResponse, error) {
	peerPublicID := strings.TrimSpace(req.GetPeerId())
	if peerPublicID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "peer_id is required")
	}

	var blockedVal int64
	if req.GetBlocked() {
		blockedVal = 1
	}
	nowMs := s.now().UnixMilli()

	err := s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		peerRow, lookupErr := q.GetPeerByPublicID(ctx, peerPublicID)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, "peer not found")
			}
			return fmt.Errorf("lookup peer: %w", lookupErr)
		}
		trustState, trustErr := peertransport.ClassifyPeerTrust(peerRow.IsContact, peerRow.IsBlocked)
		if trustErr != nil {
			s.logger.Warn("invalid peer trust state encountered in SetPeerBlocked", "peer_id", peerPublicID, "error", trustErr)
			return connect.NewError(connect.CodeFailedPrecondition, "cannot block a 1-on-1 contact; remove the contact instead")
		}
		if trustState == peertransport.PeerContact {
			s.logger.Warn("rejected SetPeerBlocked on 1-on-1 contact", "peer_id", peerPublicID)
			return connect.NewError(connect.CodeFailedPrecondition, "cannot block a 1-on-1 contact; remove the contact instead")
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

	return &wicketv1.SetPeerBlockedResponse{}, nil
}

// RespondGroupInvite accepts or declines a pending incoming group invite.
func (s *Service) RespondGroupInvite(
	ctx context.Context,
	req *wicketv1.RespondGroupInviteRequest,
) (*wicketv1.RespondGroupInviteResponse, error) {
	inviteID := strings.TrimSpace(req.GetInviteId())
	if inviteID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "invite_id is required")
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

	// Pre-read and decrypt invite/snapshot payloads outside BEGIN IMMEDIATE.
	var preInv sqlcgen.GroupInvite
	var hasPreInv bool
	var preInvProofBytes, preInvSnapBytes []byte
	var preInvSnapCT, preInvSnapNonce []byte
	var preConv sqlcgen.Conversation
	var hasPreConv bool
	var preConvSnapBytes []byte
	if req.GetAccept() {
		if rInv, rErr := s.store.Reader().GetGroupInviteByInviteID(ctx, inviteID); rErr == nil {
			preInv = rInv
			hasPreInv = true
			if pBytes, decErr := s.store.DecryptGroupInviteProof(rInv.InviteID, rInv.ProofCiphertext, rInv.ProofNonce); decErr != nil {
				return nil, connect.NewError(connect.CodeFailedPrecondition, "stored invite proof is invalid")
			} else {
				preInvProofBytes = pBytes
			}
			if sBytes, decErr := s.store.DecryptGroupInviteSnapshot(rInv.InviteID, rInv.SnapshotCiphertext, rInv.SnapshotNonce); decErr != nil {
				return nil, connect.NewError(connect.CodeFailedPrecondition, "stored group snapshot is invalid")
			} else {
				preInvSnapBytes = sBytes
				var encErr error
				preInvSnapCT, preInvSnapNonce, encErr = s.store.EncryptConversationBaseSnapshot(rInv.GroupID, preInvSnapBytes)
				if encErr != nil {
					return nil, connect.Errorf(connect.CodeInternal, "encrypt base snapshot: %v", encErr).WithCause(encErr)
				}
			}
			if rConv, cErr := s.store.Reader().GetConversationByPublicID(ctx, rInv.GroupID); cErr == nil && rConv.Kind == "group" {
				if cb, decErr := s.store.DecryptConversationBaseSnapshot(rConv.PublicID, rConv.BaseSnapshotCiphertext, rConv.BaseSnapshotNonce); decErr != nil {
					return nil, connect.Errorf(connect.CodeInternal, "decrypt existing base_snapshot: %v", decErr).WithCause(decErr)
				} else {
					preConv = rConv
					hasPreConv = true
					preConvSnapBytes = cb
				}
			} else if cErr != nil && !errors.Is(cErr, sql.ErrNoRows) {
				return nil, connect.Errorf(connect.CodeInternal, "lookup group conversation: %v", cErr).WithCause(cErr)
			}
		} else if !errors.Is(rErr, sql.ErrNoRows) {
			return nil, connect.Errorf(connect.CodeInternal, "lookup group invite: %v", rErr).WithCause(rErr)
		}
	}

	var inviteProto *wicketv1.GroupInvite
	var convProto *wicketv1.Conversation
	var eventIDs []int64
	expired := false
	enqueued := false

	err = s.store.WithTx(ctx, func(q *sqlcgen.Queries) error {
		inv, lookupErr := q.GetGroupInviteByInviteID(ctx, inviteID)
		if lookupErr != nil {
			if errors.Is(lookupErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeNotFound, "group invite not found")
			}
			return fmt.Errorf("lookup group invite: %w", lookupErr)
		}
		if inv.Direction != inviteDirectionIncoming {
			return connect.NewError(connect.CodeFailedPrecondition, "only incoming group invites can be responded to")
		}
		if inv.Status != InviteStatusPending {
			return connect.Errorf(connect.CodeFailedPrecondition, "group invite is already %s", inv.Status)
		}
		if inv.ExpiresAt <= nowMs {
			updated, expErr := transitionGroupInviteTx(ctx, q, inv, InviteStatusExpired, nowMs)
			if expErr != nil {
				return fmt.Errorf("mark invite expired: %w", expErr)
			}
			expProto, protoErr := s.groupInviteRowToProto(updated, nowMs)
			if protoErr != nil {
				return protoErr
			}
			ev, evErr := events.InsertTx(ctx, s.store, q, events.GroupInviteUpdated(expProto), nowMs)
			if evErr != nil {
				return evErr
			}
			eventIDs = append(eventIDs, ev.ID)
			expired = true
			return nil
		}

		if !req.GetAccept() {
			updated, updErr := transitionGroupInviteTx(ctx, q, inv, InviteStatusDeclined, nowMs)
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
			var protoErr error
			inviteProto, protoErr = s.groupInviteRowToProto(updated, nowMs)
			if protoErr != nil {
				return protoErr
			}
			ev, evErr := events.InsertTx(ctx, s.store, q, events.GroupInviteUpdated(inviteProto), nowMs)
			if evErr != nil {
				return evErr
			}
			eventIDs = append(eventIDs, ev.ID)
			return nil
		}

		invProofBytes := preInvProofBytes
		if !hasPreInv || !bytes.Equal(inv.ProofCiphertext, preInv.ProofCiphertext) || !bytes.Equal(inv.ProofNonce, preInv.ProofNonce) {
			var decErr error
			invProofBytes, decErr = s.store.DecryptGroupInviteProof(inv.InviteID, inv.ProofCiphertext, inv.ProofNonce)
			if decErr != nil {
				return connect.NewError(connect.CodeFailedPrecondition, "stored invite proof is invalid")
			}
		}
		invSnapBytes := preInvSnapBytes
		invSnapCT, invSnapNonce := preInvSnapCT, preInvSnapNonce
		if !hasPreInv || !bytes.Equal(inv.SnapshotCiphertext, preInv.SnapshotCiphertext) || !bytes.Equal(inv.SnapshotNonce, preInv.SnapshotNonce) {
			var decErr error
			invSnapBytes, decErr = s.store.DecryptGroupInviteSnapshot(inv.InviteID, inv.SnapshotCiphertext, inv.SnapshotNonce)
			if decErr != nil {
				return connect.NewError(connect.CodeFailedPrecondition, "stored group snapshot is invalid")
			}
			var encErr error
			invSnapCT, invSnapNonce, encErr = s.store.EncryptConversationBaseSnapshot(inv.GroupID, invSnapBytes)
			if encErr != nil {
				return fmt.Errorf("encrypt base snapshot: %w", encErr)
			}
		}
		var proof wicketv1.GroupInviteProof
		if unmErr := unmarshalDiscardUnknown(invProofBytes, &proof); unmErr != nil {
			return connect.NewError(connect.CodeFailedPrecondition, "stored invite proof is invalid")
		}
		var snap wicketv1.GroupSnapshot
		if unmErr := unmarshalDiscardUnknown(invSnapBytes, &snap); unmErr != nil {
			return connect.NewError(connect.CodeFailedPrecondition, "stored group snapshot is invalid")
		}

		inviterKey, keyErr := q.GetPeerWithKeyByKeyID(ctx, inv.InviterKeyID)
		if keyErr != nil {
			if errors.Is(keyErr, sql.ErrNoRows) {
				return connect.NewError(connect.CodeFailedPrecondition, "inviter key is no longer trusted")
			}
			return fmt.Errorf("lookup inviter key: %w", keyErr)
		}
		inviterKeys, ikErr := q.ListPeerKeysByPeerID(ctx, inviterKey.PeerID)
		if ikErr != nil {
			return fmt.Errorf("list inviter peer keys: %w", ikErr)
		}
		proofKey, okProofKey := findValidPeerKeyByID(inviterKeys, proof.GetInviterKeyId(), nowMs)
		if !okProofKey {
			return connect.NewError(connect.CodeFailedPrecondition, "invite proof key is expired or does not belong to inviter")
		}
		if proof.GetExpiresAtUnixMs()-proof.GetIssuedAtUnixMs() > DefaultInviteTTL.Milliseconds() {
			return connect.NewError(connect.CodeFailedPrecondition, "invite proof lifetime exceeds maximum group invite TTL")
		}
		if proofKey.ValidUntil.Valid && proof.GetIssuedAtUnixMs() > proofKey.ValidUntil.Int64 {
			return connect.NewError(connect.CodeFailedPrecondition, "invite proof was issued after inviter key expired")
		}
		snapKey, okSnapKey := findValidPeerKeyByID(inviterKeys, snap.GetSignerKeyId(), nowMs)
		if !okSnapKey {
			return connect.NewError(connect.CodeFailedPrecondition, "group snapshot signer key is expired or does not belong to inviter")
		}
		if verifyErr := peercrypto.VerifyGroupInviteProof(s.registry, &proof, proofKey.PublicKey); verifyErr != nil {
			return connect.Errorf(connect.CodeFailedPrecondition, "invalid invite proof signature: %v", verifyErr).WithCause(verifyErr)
		}
		if verifyErr := peercrypto.VerifyGroupSnapshot(s.registry, &snap, snapKey.PublicKey); verifyErr != nil {
			return connect.Errorf(connect.CodeFailedPrecondition, "invalid group snapshot signature: %v", verifyErr).WithCause(verifyErr)
		}
		localKeys, lkErr := q.ListServerKeys(ctx)
		if lkErr != nil {
			return fmt.Errorf("list local server keys: %w", lkErr)
		}
		if !containsServerKeyID(localKeys, proof.GetInviteeKeyId()) {
			return connect.NewError(connect.CodeFailedPrecondition, "group invite proof is for a different server key")
		}

		alreadyInRoster := slices.ContainsFunc(snap.GetRoster(), func(m *wicketv1.GroupMemberRef) bool {
			return containsServerKeyID(localKeys, m.GetKeyId())
		})
		if !alreadyInRoster && len(snap.GetRoster()) >= MaxGroupMembers {
			return connect.Errorf(connect.CodeFailedPrecondition, "group has reached the %d-member limit", MaxGroupMembers)
		}

		var convID int64
		existingConv, convErr := q.GetConversationByPublicID(ctx, inv.GroupID)
		switch {
		case convErr == nil:
			if existingConv.Kind != "group" {
				return connect.NewError(connect.CodeFailedPrecondition, "conversation ID conflicts with non-group conversation")
			}
			if !existingConv.LeftAt.Valid {
				return connect.NewError(connect.CodeFailedPrecondition, "already an active member of this group")
			}
			lastFolded, foldCheckErr := foldConversationTx(ctx, s.store, q, existingConv, localKey.KeyID, nowMs)
			if foldCheckErr != nil {
				return foldCheckErr
			}
			inviterMember, _, knownInviter := rosterLookup(lastFolded, inv.InviterKeyID)
			inviterWasAdmin := knownInviter && isAdminOrOwner(inviterMember.Role)
			signerMember, _, knownSigner := rosterLookup(lastFolded, snap.GetSignerKeyId())
			signerWasAdmin := knownSigner && isAdminOrOwner(signerMember.Role)
			isDescendant := false
			existingSnapBytes := preConvSnapBytes
			if !hasPreConv || !bytes.Equal(existingConv.BaseSnapshotCiphertext, preConv.BaseSnapshotCiphertext) || !bytes.Equal(existingConv.BaseSnapshotNonce, preConv.BaseSnapshotNonce) {
				var decSnapErr error
				existingSnapBytes, decSnapErr = s.store.DecryptConversationBaseSnapshot(existingConv.PublicID, existingConv.BaseSnapshotCiphertext, existingConv.BaseSnapshotNonce)
				if decSnapErr != nil {
					return fmt.Errorf("decrypt existing base_snapshot: %w", decSnapErr)
				}
			}
			if signerWasAdmin && len(existingSnapBytes) > 0 && existingConv.BaseSnapshotHash != "" {
				var curSnap wicketv1.GroupSnapshot
				if unmarshalDiscardUnknown(existingSnapBytes, &curSnap) == nil {
					if snap.GetPrevSnapshotHash() == existingConv.BaseSnapshotHash &&
						snap.GetSnapshotAtUnixMs() >= curSnap.GetSnapshotAtUnixMs() {
						isDescendant = true
					}
				}
			}
			if !inviterWasAdmin && !isDescendant {
				return connect.NewError(connect.CodePermissionDenied, "inviter is not a known owner or admin and snapshot is not signed by a known owner or admin")
			}
			if updSnapErr := q.UpdateGroupBaseSnapshot(ctx, sqlcgen.UpdateGroupBaseSnapshotParams{
				BaseSnapshotCiphertext: invSnapCT,
				BaseSnapshotNonce:      invSnapNonce,
				BaseSnapshotHash:       snap.GetSnapshotHash(),
				UpdatedAt:              nowMs,
				ID:                     existingConv.ID,
			}); updSnapErr != nil {
				return fmt.Errorf("update base snapshot on rejoin: %w", updSnapErr)
			}
			convID = existingConv.ID
		case errors.Is(convErr, sql.ErrNoRows):
			created, insErr := q.InsertGroupConversation(ctx, sqlcgen.InsertGroupConversationParams{
				PublicID:               inv.GroupID,
				EncryptedName:          snap.GetEncryptedName(),
				OwnRole:                RoleMember,
				BaseSnapshotCiphertext: invSnapCT,
				BaseSnapshotNonce:      invSnapNonce,
				BaseSnapshotHash:       snap.GetSnapshotHash(),
				LeftAt:                 sql.NullInt64{},
				CreatedAt:              nowMs,
				UpdatedAt:              nowMs,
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
		evTs, tsErr := nextLocalEventTimestampTx(ctx, s.store, q, reloadedConv, localKey.KeyID, nowMs)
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
		if insEvErr := s.insertGroupEventFromReqTx(ctx, q, joinReq, nowMs); insEvErr != nil {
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
			return connect.NewError(connect.CodeFailedPrecondition, "group invite did not grant active membership")
		}
		if woke {
			enqueued = true
		}

		updatedInv, updErr := transitionGroupInviteTx(ctx, q, inv, InviteStatusAccepted, nowMs)
		if updErr != nil {
			return fmt.Errorf("mark invite accepted: %w", updErr)
		}
		var protoErr error
		inviteProto, protoErr = s.groupInviteRowToProto(updatedInv, nowMs)
		if protoErr != nil {
			return protoErr
		}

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
			sysEvID, sysErr := insertSystemMessageTx(ctx, s.store, q, convID, inv.GroupID, &wicketv1.SystemEvent{
				Type:         EventMemberJoined,
				ActorIsSelf:  true,
				TargetIsSelf: true,
			}, nowMs)
			if sysErr != nil {
				return sysErr
			}
			eventIDs = append(eventIDs, sysEvID)
		}

		evInv, evErr := events.InsertTx(ctx, s.store, q, events.GroupInviteUpdated(inviteProto), nowMs)
		if evErr != nil {
			return evErr
		}
		evGrp, evErr := events.InsertTx(ctx, s.store, q, events.GroupUpdated(convProto), nowMs)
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
		return nil, connect.NewError(connect.CodeFailedPrecondition, "group invite has expired")
	}
	if enqueued {
		s.wakeControlOutbox()
	}

	return &wicketv1.RespondGroupInviteResponse{
		Invite:       inviteProto,
		Conversation: convProto,
	}, nil
}

// PromoteGroupMember promotes an active member to admin and fans out MEMBER_PROMOTED.
func (s *Service) PromoteGroupMember(
	ctx context.Context,
	req *wicketv1.PromoteGroupMemberRequest,
) (*wicketv1.PromoteGroupMemberResponse, error) {
	convID := strings.TrimSpace(req.GetConversationId())
	peerPublicID := strings.TrimSpace(req.GetPeerId())
	if convID == "" || peerPublicID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "conversation_id and peer_id are required")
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
			return connect.NewError(connect.CodeNotFound, "member not found in group")
		}
		if target.Role != RoleMember {
			return connect.NewError(connect.CodeFailedPrecondition, "member is already an owner or admin")
		}
		targetKeyID := target.KeyID
		if targetKeyID == "" {
			return connect.NewError(connect.CodeFailedPrecondition, "member has no key_id")
		}

		evTs, tsErr := nextLocalEventTimestampTx(ctx, s.store, q, conv, localKey.KeyID, nowMs)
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
		if insErr := s.insertGroupEventFromReqTx(ctx, q, evReq, nowMs); insErr != nil {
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
			sysEvID, sysErr := insertSystemMessageTx(ctx, s.store, q, conv.ID, conv.PublicID, &wicketv1.SystemEvent{
				Type:         EventMemberPromoted,
				ActorIsSelf:  true,
				TargetPeerId: target.PeerPublicID,
			}, nowMs)
			if sysErr != nil {
				return sysErr
			}
			eventIDs = append(eventIDs, sysEvID)
		}

		ev, evErr := events.InsertTx(ctx, s.store, q, events.GroupUpdated(convProto), nowMs)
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

	return &wicketv1.PromoteGroupMemberResponse{}, nil
}

// DemoteGroupAdmin demotes an active admin to member (owner-only) and fans out
// ADMIN_DEMOTED.
func (s *Service) DemoteGroupAdmin(
	ctx context.Context,
	req *wicketv1.DemoteGroupAdminRequest,
) (*wicketv1.DemoteGroupAdminResponse, error) {
	convID := strings.TrimSpace(req.GetConversationId())
	peerPublicID := strings.TrimSpace(req.GetPeerId())
	if convID == "" || peerPublicID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "conversation_id and peer_id are required")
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
			return connect.NewError(connect.CodeNotFound, "member not found in group")
		}
		if target.Role != RoleAdmin {
			return connect.NewError(connect.CodeFailedPrecondition, "only admins can be demoted")
		}
		targetKeyID := target.KeyID
		if targetKeyID == "" {
			return connect.NewError(connect.CodeFailedPrecondition, "member has no key_id")
		}

		evTs, tsErr := nextLocalEventTimestampTx(ctx, s.store, q, conv, localKey.KeyID, nowMs)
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
		if insErr := s.insertGroupEventFromReqTx(ctx, q, evReq, nowMs); insErr != nil {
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
			sysEvID, sysErr := insertSystemMessageTx(ctx, s.store, q, conv.ID, conv.PublicID, &wicketv1.SystemEvent{
				Type:         EventAdminDemoted,
				ActorIsSelf:  true,
				TargetPeerId: target.PeerPublicID,
			}, nowMs)
			if sysErr != nil {
				return sysErr
			}
			eventIDs = append(eventIDs, sysEvID)
		}

		ev, evErr := events.InsertTx(ctx, s.store, q, events.GroupUpdated(convProto), nowMs)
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

	return &wicketv1.DemoteGroupAdminResponse{}, nil
}

// StepDownGroupAdmin demotes the local server from admin to member if at least
// one other owner or admin remains, and fans out ADMIN_STEPPED_DOWN.
func (s *Service) StepDownGroupAdmin(
	ctx context.Context,
	req *wicketv1.StepDownGroupAdminRequest,
) (*wicketv1.StepDownGroupAdminResponse, error) {
	convID := strings.TrimSpace(req.GetConversationId())
	if convID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "conversation_id is required")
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
				return connect.NewError(connect.CodeFailedPrecondition, "group owner cannot step down as admin")
			}
			return connect.NewError(connect.CodePermissionDenied, "only group admins can step down")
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
			return connect.NewError(connect.CodeFailedPrecondition, "cannot step down as the last admin")
		}

		evTs, tsErr := nextLocalEventTimestampTx(ctx, s.store, q, conv, localKey.KeyID, nowMs)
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
		if insErr := s.insertGroupEventFromReqTx(ctx, q, evReq, nowMs); insErr != nil {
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
			sysEvID, sysErr := insertSystemMessageTx(ctx, s.store, q, conv.ID, conv.PublicID, &wicketv1.SystemEvent{
				Type:        EventAdminSteppedDown,
				ActorIsSelf: true,
			}, nowMs)
			if sysErr != nil {
				return sysErr
			}
			eventIDs = append(eventIDs, sysEvID)
		}

		ev, evErr := events.InsertTx(ctx, s.store, q, events.GroupUpdated(convProto), nowMs)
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

	return &wicketv1.StepDownGroupAdminResponse{}, nil
}

// RemoveGroupMember removes an active member (only owner can remove admins;
// nobody can remove the owner) and fans out MEMBER_REMOVED to all previously
// active members (including the removed member).
func (s *Service) RemoveGroupMember(
	ctx context.Context,
	req *wicketv1.RemoveGroupMemberRequest,
) (*wicketv1.RemoveGroupMemberResponse, error) {
	convID := strings.TrimSpace(req.GetConversationId())
	peerPublicID := strings.TrimSpace(req.GetPeerId())
	if convID == "" || peerPublicID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "conversation_id and peer_id are required")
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
			return connect.NewError(connect.CodeNotFound, "member not found in group")
		}
		if target.Role == RoleOwner {
			return connect.NewError(connect.CodeFailedPrecondition, "group owner cannot be removed")
		}
		if target.Role == RoleAdmin && conv.OwnRole != RoleOwner {
			return connect.NewError(connect.CodePermissionDenied, "only the group owner can remove an admin")
		}
		targetKeyID := target.KeyID
		if targetKeyID == "" {
			return connect.NewError(connect.CodeFailedPrecondition, "member has no key_id")
		}

		// Capture all active members BEFORE fold so the removed peer also receives MEMBER_REMOVED.
		recipients := memberPeerIDs(members)

		evTs, tsErr := nextLocalEventTimestampTx(ctx, s.store, q, conv, localKey.KeyID, nowMs)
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
		if insErr := s.insertGroupEventFromReqTx(ctx, q, evReq, nowMs); insErr != nil {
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
			updatedInv, updInvErr := transitionGroupInviteTx(ctx, q, pInv, InviteStatusRevoked, nowMs)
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
			revTs, revTsErr := nextLocalEventTimestampTx(ctx, s.store, q, conv, localKey.KeyID, nowMs)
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
			if insRevErr := s.insertGroupEventFromReqTx(ctx, q, revReq, nowMs); insRevErr != nil {
				return insRevErr
			}
			revokeEvents = append(revokeEvents, revReq)
			invProto, protoErr := s.groupInviteRowToProto(updatedInv, nowMs)
			if protoErr != nil {
				return protoErr
			}
			evInv, evInvErr := events.InsertTx(ctx, s.store, q, events.GroupInviteUpdated(invProto), nowMs)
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
			sysEvID, sysErr := insertSystemMessageTx(ctx, s.store, q, conv.ID, conv.PublicID, &wicketv1.SystemEvent{
				Type:         EventMemberRemoved,
				ActorIsSelf:  true,
				TargetPeerId: target.PeerPublicID,
			}, nowMs)
			if sysErr != nil {
				return sysErr
			}
			eventIDs = append(eventIDs, sysEvID)
		}

		ev, evErr := events.InsertTx(ctx, s.store, q, events.GroupUpdated(convProto), nowMs)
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

	return &wicketv1.RemoveGroupMemberResponse{}, nil
}

// LeaveGroup removes the local server from a group (requiring a successor when
// leaving as the sole owner or last admin with remaining members) and fans out
// MEMBER_LEFT.
func (s *Service) LeaveGroup(
	ctx context.Context,
	req *wicketv1.LeaveGroupRequest,
) (*wicketv1.LeaveGroupResponse, error) {
	convID := strings.TrimSpace(req.GetConversationId())
	successorPeerID := strings.TrimSpace(req.GetSuccessorPeerId())
	if convID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "conversation_id is required")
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
				return connect.NewError(connect.CodeFailedPrecondition, "departing owner or admin must nominate a successor before leaving")
			}
			succ, found := findMemberByPeerPublicID(members, successorPeerID)
			if !found {
				return connect.NewError(connect.CodeNotFound, "successor is not an active member of this group")
			}
			successorKeyID = succ.KeyID
			if successorKeyID == "" {
				return connect.NewError(connect.CodeFailedPrecondition, "successor has no key_id")
			}
		} else if successorPeerID != "" {
			succ, found := findMemberByPeerPublicID(members, successorPeerID)
			if !found {
				return connect.NewError(connect.CodeNotFound, "successor is not an active member of this group")
			}
			successorKeyID = succ.KeyID
		}

		recipients := memberPeerIDs(members)

		evTs, tsErr := nextLocalEventTimestampTx(ctx, s.store, q, conv, localKey.KeyID, nowMs)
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
		if insErr := s.insertGroupEventFromReqTx(ctx, q, evReq, nowMs); insErr != nil {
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
			sysEvID, sysErr := insertSystemMessageTx(ctx, s.store, q, conv.ID, conv.PublicID, &wicketv1.SystemEvent{
				Type:        EventMemberLeft,
				ActorIsSelf: true,
			}, nowMs)
			if sysErr != nil {
				return sysErr
			}
			eventIDs = append(eventIDs, sysEvID)
		}

		ev, evErr := events.InsertTx(ctx, s.store, q, events.GroupUpdated(convProto), nowMs)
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

	return &wicketv1.LeaveGroupResponse{}, nil
}

func parseOptionalUUID(raw, field string) (string, error) {
	if raw == "" {
		return uuid.NewV7().String(), nil
	}
	id := strings.TrimSpace(raw)
	if _, err := uuid.Parse(id); err != nil {
		return "", fmt.Errorf("%s must be a valid UUID", field)
	}
	return id, nil
}

func (s *Service) createAndEnqueueInviteTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	localKey store.ServerKey,
	localDisplayName string,
	groupID string,
	inviteID string,
	encryptedName []byte,
	encryptedMetaKey *wicketv1.EncryptedPayload,
	snap *wicketv1.GroupSnapshot,
	snapBytes []byte,
	targetPeer sqlcgen.Peer,
	targetKey sqlcgen.PeerKey,
	nowMs int64,
) (*wicketv1.GroupInvite, []int64, error) {
	if inviteID == "" {
		inviteID = uuid.NewV7().String()
	}
	if _, dupErr := q.GetGroupInviteByInviteID(ctx, inviteID); dupErr == nil {
		return nil, nil, connect.NewError(connect.CodeAlreadyExists, "invite_id already exists")
	} else if !errors.Is(dupErr, sql.ErrNoRows) {
		return nil, nil, fmt.Errorf("check duplicate invite_id: %w", dupErr)
	}
	expiredEventIDs, expErr := s.expireStalePendingGroupInvitesTx(ctx, q, nowMs)
	if expErr != nil {
		return nil, nil, expErr
	}
	existingPending, pendErr := q.ListPendingGroupInvitesByGroupAndInvitee(ctx, sqlcgen.ListPendingGroupInvitesByGroupAndInviteeParams{
		GroupID:      groupID,
		InviteeKeyID: targetKey.KeyID,
	})
	if pendErr != nil {
		return nil, nil, fmt.Errorf("check existing pending group invite: %w", pendErr)
	}
	if len(existingPending) > 0 {
		return nil, nil, connect.NewError(connect.CodeAlreadyExists, "a pending invite already exists for this contact")
	}

	targetBaseURL, decErr := s.store.DecryptPeerBaseURL(targetPeer.BaseUrlBlindIndex, targetPeer.BaseUrlCiphertext, targetPeer.BaseUrlNonce)
	if decErr != nil {
		return nil, nil, fmt.Errorf("decrypt target peer base_url: %w", decErr)
	}
	targetDisplayName, decErr := s.store.DecryptPeerDisplayName(targetPeer.BaseUrlBlindIndex, targetPeer.DisplayNameCiphertext, targetPeer.DisplayNameNonce)
	if decErr != nil {
		return nil, nil, fmt.Errorf("decrypt target peer display_name: %w", decErr)
	}

	expiresAtMs := nowMs + s.inviteTTL.Milliseconds()

	proof, err := peercrypto.SignGroupInviteProof(s.registry, &wicketv1.GroupInviteProof{
		InviteId:        inviteID,
		GroupId:         groupID,
		SuiteId:         localKey.SuiteID,
		InviterKeyId:    localKey.KeyID,
		InviteeBaseUrl:  targetBaseURL,
		InviteeKeyId:    targetKey.KeyID,
		IssuedAtUnixMs:  nowMs,
		ExpiresAtUnixMs: expiresAtMs,
	}, localKey.PrivateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("sign group invite proof: %w", err)
	}
	proofBytes, err := proto.Marshal(proof)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal group invite proof: %w", err)
	}

	inviterURLCT, inviterURLNonce, err := s.store.EncryptGroupInviteInviterBaseURL(inviteID, s.publicURL)
	if err != nil {
		return nil, nil, fmt.Errorf("encrypt inviter base_url: %w", err)
	}
	inviterNameCT, inviterNameNonce, err := s.store.EncryptGroupInviteInviterDisplayName(inviteID, localDisplayName)
	if err != nil {
		return nil, nil, fmt.Errorf("encrypt inviter display_name: %w", err)
	}
	inviteeURLCT, inviteeURLNonce, err := s.store.EncryptGroupInviteInviteeBaseURL(inviteID, targetBaseURL)
	if err != nil {
		return nil, nil, fmt.Errorf("encrypt invitee base_url: %w", err)
	}
	inviteeNameCT, inviteeNameNonce, err := s.store.EncryptGroupInviteInviteeDisplayName(inviteID, targetDisplayName)
	if err != nil {
		return nil, nil, fmt.Errorf("encrypt invitee display_name: %w", err)
	}
	proofCT, proofNonce, err := s.store.EncryptGroupInviteProof(inviteID, proofBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("encrypt invite proof: %w", err)
	}
	snapCT, snapNonce, err := s.store.EncryptGroupInviteSnapshot(inviteID, snapBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("encrypt group snapshot: %w", err)
	}

	var encMetaKeyBytes []byte
	if encryptedMetaKey != nil {
		var mErr error
		encMetaKeyBytes, mErr = proto.Marshal(encryptedMetaKey)
		if mErr != nil {
			return nil, nil, fmt.Errorf("marshal encrypted_metadata_key: %w", mErr)
		}
	}

	invRow, err := q.InsertGroupInvite(ctx, sqlcgen.InsertGroupInviteParams{
		InviteID:                     inviteID,
		GroupID:                      groupID,
		EncryptedName:                encryptedName,
		EncryptedMetadataKey:         encMetaKeyBytes,
		Direction:                    inviteDirectionOutgoing,
		InviterBaseUrlCiphertext:     inviterURLCT,
		InviterBaseUrlNonce:          inviterURLNonce,
		InviterDisplayNameCiphertext: inviterNameCT,
		InviterDisplayNameNonce:      inviterNameNonce,
		InviterKeyID:                 localKey.KeyID,
		InviteeBaseUrlCiphertext:     inviteeURLCT,
		InviteeBaseUrlNonce:          inviteeURLNonce,
		InviteeDisplayNameCiphertext: inviteeNameCT,
		InviteeDisplayNameNonce:      inviteeNameNonce,
		InviteeKeyID:                 targetKey.KeyID,
		ProofCiphertext:              proofCT,
		ProofNonce:                   proofNonce,
		SnapshotCiphertext:           snapCT,
		SnapshotNonce:                snapNonce,
		Status:                       InviteStatusPending,
		ExpiresAt:                    expiresAtMs,
		CreatedAt:                    nowMs,
		UpdatedAt:                    nowMs,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("insert outgoing group invite: %w", err)
	}

	rpcPayload, err := proto.Marshal(&wicketv1.DeliverGroupInviteRequest{
		Proof:                proof,
		InviterBaseUrl:       s.publicURL,
		InviterDisplayName:   localDisplayName,
		Snapshot:             snap,
		EncryptedMetadataKey: encryptedMetaKey,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("marshal DeliverGroupInviteRequest: %w", err)
	}

	if _, err := controloutbox.EnqueueTx(
		ctx,
		s.store,
		q,
		controloutbox.RPCTypeDeliverGroupInvite,
		targetPeer.ID,
		inviteID,
		rpcPayload,
		nowMs,
		s.controlRetryWindow(),
	); err != nil {
		return nil, nil, fmt.Errorf("enqueue DeliverGroupInvite: %w", err)
	}

	return groupInviteProtoFromPlaintext(invRow, localDisplayName, targetDisplayName, s.publicURL, targetBaseURL, snap, nowMs), expiredEventIDs, nil
}

func decryptGroupEvent(st *store.Store, row sqlcgen.GroupEvent) (GroupEvent, error) {
	targetBaseURL, err := st.DecryptGroupEventTargetBaseURL(row.EventID, row.TargetBaseUrlCiphertext, row.TargetBaseUrlNonce)
	if err != nil {
		return GroupEvent{}, fmt.Errorf("decrypt group event target_base_url: %w", err)
	}
	targetDisplayName, err := st.DecryptGroupEventTargetDisplayName(row.EventID, row.TargetDisplayNameCiphertext, row.TargetDisplayNameNonce)
	if err != nil {
		return GroupEvent{}, fmt.Errorf("decrypt group event target_display_name: %w", err)
	}
	inviteProof, err := st.DecryptGroupEventInviteProof(row.EventID, row.InviteProofCiphertext, row.InviteProofNonce)
	if err != nil {
		return GroupEvent{}, fmt.Errorf("decrypt group event invite_proof: %w", err)
	}
	return GroupEvent{
		ID:                row.ID,
		EventID:           row.EventID,
		GroupID:           row.GroupID,
		EventType:         row.EventType,
		ActorKeyID:        row.ActorKeyID,
		TargetKeyID:       row.TargetKeyID,
		TargetBaseUrl:     targetBaseURL,
		TargetDisplayName: targetDisplayName,
		EncryptedName:     row.EncryptedName,
		SuccessorKeyID:    row.SuccessorKeyID,
		InviteID:          row.InviteID,
		InviteProof:       inviteProof,
		EventSignature:    row.EventSignature,
		TimestampUnixMs:   row.TimestampUnixMs,
		ReceivedAt:        row.ReceivedAt,
	}, nil
}

func foldConversationTx(
	ctx context.Context,
	st *store.Store,
	q *sqlcgen.Queries,
	conv sqlcgen.Conversation,
	ownKeyID string,
	fallbackLeftAtMs int64,
) (*FoldedState, error) {
	baseSnapBytes, decErr := st.DecryptConversationBaseSnapshot(conv.PublicID, conv.BaseSnapshotCiphertext, conv.BaseSnapshotNonce)
	if decErr != nil {
		return nil, fmt.Errorf("decrypt base_snapshot: %w", decErr)
	}
	if len(baseSnapBytes) == 0 {
		return nil, errors.New("group conversation has no base_snapshot")
	}

	var baseSnap wicketv1.GroupSnapshot
	if unmErr := unmarshalDiscardUnknown(baseSnapBytes, &baseSnap); unmErr != nil {
		return nil, fmt.Errorf("unmarshal base_snapshot: %w", unmErr)
	}

	evRows, err := q.ListGroupEventsByGroupID(ctx, conv.PublicID)
	if err != nil {
		return nil, fmt.Errorf("list group events: %w", err)
	}
	events := make([]GroupEvent, 0, len(evRows))
	for _, row := range evRows {
		ev, evDecErr := decryptGroupEvent(st, row)
		if evDecErr != nil {
			return nil, evDecErr
		}
		events = append(events, ev)
	}

	if conv.LeftAt.Valid {
		fallbackLeftAtMs = conv.LeftAt.Int64
	}
	keyAliases, aliasErr := buildKeyAliasesTx(ctx, q, &baseSnap, ownKeyID)
	if aliasErr != nil {
		return nil, aliasErr
	}
	folded, err := FoldWithAliases(&baseSnap, events, ownKeyID, fallbackLeftAtMs, keyAliases)
	if err != nil {
		return nil, fmt.Errorf("fold group state: %w", err)
	}
	return folded, nil
}

func buildKeyAliasesTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	baseSnap *wicketv1.GroupSnapshot,
	ownKeyID string,
) (map[string]string, error) {
	rosterKeys := make(map[string]struct{}, len(baseSnap.GetRoster()))
	for _, m := range baseSnap.GetRoster() {
		if m != nil && m.GetKeyId() != "" {
			rosterKeys[m.GetKeyId()] = struct{}{}
		}
	}

	aliases := make(map[string]string)

	allPeerKeys, err := q.ListAllPeerKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("list all peer keys: %w", err)
	}
	byPeer := make(map[int64][]string)
	for _, pk := range allPeerKeys {
		byPeer[pk.PeerID] = append(byPeer[pk.PeerID], pk.KeyID)
	}
	for _, keyIDs := range byPeer {
		if len(keyIDs) <= 1 {
			continue
		}
		canon := keyIDs[len(keyIDs)-1]
		for _, kid := range keyIDs {
			if _, inRoster := rosterKeys[kid]; inRoster {
				canon = kid
				break
			}
		}
		for _, kid := range keyIDs {
			aliases[kid] = canon
		}
	}

	localKeys, err := q.ListServerKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("list local server keys: %w", err)
	}
	if len(localKeys) > 1 {
		canon := ownKeyID
		for _, lk := range localKeys {
			if _, inRoster := rosterKeys[lk.KeyID]; inRoster {
				canon = lk.KeyID
				break
			}
		}
		for _, lk := range localKeys {
			aliases[lk.KeyID] = canon
		}
	}

	return aliases, nil
}

func containsServerKeyID(keys []sqlcgen.ServerKey, keyID string) bool {
	for _, k := range keys {
		if k.KeyID == keyID {
			return true
		}
	}
	return false
}

func groupRosterStateTx(
	ctx context.Context,
	st *store.Store,
	q *sqlcgen.Queries,
	conv sqlcgen.Conversation,
	members []sqlcgen.ListGroupMembersWithDetailsRow,
	ownKeyID string,
	checkKeyID string,
	nowMs int64,
) (size int, containsCheck bool, err error) {
	if len(conv.BaseSnapshotCiphertext) > 0 {
		folded, foldErr := foldConversationTx(ctx, st, q, conv, ownKeyID, nowMs)
		if foldErr != nil {
			return 0, false, foldErr
		}
		_, _, containsCheck = rosterLookup(folded, checkKeyID)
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

	folded, err := foldConversationTx(ctx, s.store, q, conv, ownKeyID, nowMs)
	if err != nil {
		return nil, nil, false, nil, err
	}

	membership := folded.Membership()
	var leftAt sql.NullInt64
	ownRole := membership.Role
	if membership.State == LocalMemberLeft {
		leftAt = sql.NullInt64{Int64: cmp.Or(membership.LeftAtUnixMs, nowMs), Valid: true}
		ownRole = ""
	}

	updatedConv, err := q.UpdateGroupConversationState(ctx, sqlcgen.UpdateGroupConversationStateParams{
		EncryptedName: folded.EncryptedName,
		OwnRole:       ownRole,
		LeftAt:        leftAt,
		UpdatedAt:     nowMs,
		ID:            conv.ID,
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
		if sameRosterKey(folded, m.KeyID, ownKeyID) {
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
		evIDs, settleErr := settlePendingDeliveriesTx(ctx, s.store, q, conv.ID, conv.PublicID, nil, "You are no longer a member of this group.", nowMs)
		if settleErr != nil {
			return nil, nil, false, nil, settleErr
		}
		settleEventIDs = append(settleEventIDs, evIDs...)
		if err := pruneControlOutboxForGroupTx(ctx, s.store, q, conv.PublicID); err != nil {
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
				evIDs, settleErr := settlePendingDeliveriesTx(ctx, s.store, q, conv.ID, conv.PublicID, &pid, "No active recipients remain.", nowMs)
				if settleErr != nil {
					return nil, nil, false, nil, settleErr
				}
				settleEventIDs = append(settleEventIDs, evIDs...)
				if err := pruneControlOutboxForGroupPeerTx(ctx, s.store, q, conv.PublicID, existingPeerID); err != nil {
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
		EncryptedName:   updatedConv.EncryptedName,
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
	st *store.Store,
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

		agg := messaging.ComputeAggregateGroupStatus(counts, msgRow.ErrorMessage, emptyErrMsg)

		statusVersion := msgRow.StatusVersion
		statusChanged := msgRow.Status != agg.DBStatus
		if statusChanged {
			updated, updErr := q.UpdatePendingMessageStatus(ctx, sqlcgen.UpdatePendingMessageStatusParams{
				Status:       agg.DBStatus,
				ErrorMessage: agg.ErrorMessage,
				UpdatedAt:    nowMs,
				ID:           msgID,
			})
			if updErr != nil {
				if errors.Is(updErr, sql.ErrNoRows) {
					slog.Warn("group: settled message status transition rejected",
						"message_id", msgRow.PublicID,
						"target_status", agg.DBStatus,
					)
					statusChanged = false
				} else {
					return nil, fmt.Errorf("update settled group message %d status: %w", msgID, updErr)
				}
			} else {
				statusVersion = updated.StatusVersion
			}
		} else {
			bumped, bumpErr := q.BumpMessageStatusVersion(ctx, sqlcgen.BumpMessageStatusVersionParams{
				UpdatedAt: nowMs,
				ID:        msgID,
			})
			if bumpErr != nil {
				return nil, fmt.Errorf("bump settled group message %d status version: %w", msgID, bumpErr)
			}
			statusVersion = bumped
		}

		evDeliv, evErr := events.InsertTx(
			ctx,
			st,
			q,
			events.MessageDeliveryChanged(
				msgRow.PublicID,
				convPublicID,
				agg.ProtoStatus,
				int32(counts.DeliveredCount), //nolint:gosec // group member count is bounded by 50
				int32(counts.PendingCount),   //nolint:gosec // group member count is bounded by 50
				int32(counts.FailedCount),    //nolint:gosec // group member count is bounded by 50
				uint64(statusVersion),        //nolint:gosec // status_version is guaranteed >= 1 by DB CHECK constraint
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
				st,
				q,
				events.MessageStatusChanged(
					msgRow.PublicID,
					convPublicID,
					agg.ProtoStatus,
					agg.ErrorMessage,
					uint64(statusVersion), //nolint:gosec // status_version is guaranteed >= 1 by DB CHECK constraint
				),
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

func pruneControlOutboxForGroupTx(ctx context.Context, _ *store.Store, q *sqlcgen.Queries, groupID string) error {
	if err := q.DeleteGroupControlOutboxOnLeave(ctx, sql.NullString{String: groupID, Valid: true}); err != nil {
		return fmt.Errorf("prune group control outbox rows: %w", err)
	}
	return nil
}

func pruneControlOutboxForGroupPeerTx(ctx context.Context, _ *store.Store, q *sqlcgen.Queries, groupID string, peerID int64) error {
	if err := q.DeleteGroupControlOutboxForPeer(ctx, sqlcgen.DeleteGroupControlOutboxForPeerParams{
		GroupID: sql.NullString{String: groupID, Valid: true},
		PeerID:  peerID,
	}); err != nil {
		return fmt.Errorf("prune peer control outbox rows: %w", err)
	}
	return nil
}

func insertSystemMessageTx(
	ctx context.Context,
	st *store.Store,
	q *sqlcgen.Queries,
	convID int64,
	convPublicID string,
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
		Status:          wicketv1.MessageStatus_MESSAGE_STATUS_RECEIVED,
		CreatedAtUnixMs: msgRow.CreatedAt,
		IsSystem:        true,
		SystemEvent:     sysEvent,
		StatusVersion:   uint64(msgRow.StatusVersion), //nolint:gosec // status_version is guaranteed >= 1 by DB CHECK constraint
	}
	ev, evErr := events.InsertTx(ctx, st, q, events.MessageCreated(protoMsg), nowMs)
	if evErr != nil {
		return 0, evErr
	}
	return ev.ID, nil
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
		if pk.IsContact == 0 && m.DisplayName != "" && pk.DisplayNameCiphertext == nil {
			nameCT, nameNonce, encErr := s.store.EncryptPeerDisplayName(pk.BaseUrlBlindIndex, m.DisplayName)
			if encErr != nil {
				return 0, "", false, fmt.Errorf("encrypt group peer display name: %w", encErr)
			}
			if updErr := q.UpdateGroupPeerDisplayName(ctx, sqlcgen.UpdateGroupPeerDisplayNameParams{
				DisplayNameCiphertext: nameCT,
				DisplayNameNonce:      nameNonce,
				UpdatedAt:             nowMs,
				ID:                    pk.PeerID,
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
	if _, lookupErr := q.GetPeerByBaseURLBlindIndex(ctx, s.store.PeerBaseURLBlindIndex(normURL)); lookupErr == nil {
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

	urlCT, urlNonce, urlIdx, encErr := s.store.EncryptPendingPeerBaseURL(convID, m.KeyID, normURL)
	if encErr != nil {
		return 0, "", false, fmt.Errorf("encrypt pending peer base_url: %w", encErr)
	}
	pendNameCT, pendNameNonce, encErr := s.store.EncryptPendingPeerDisplayName(convID, m.KeyID, nameutil.SanitizeTruncate(m.DisplayName))
	if encErr != nil {
		return 0, "", false, fmt.Errorf("encrypt pending peer display_name: %w", encErr)
	}
	if _, insErr := q.UpsertGroupPendingPeer(ctx, sqlcgen.UpsertGroupPendingPeerParams{
		ConversationID:        convID,
		ExpectedKeyID:         m.KeyID,
		BaseUrlCiphertext:     urlCT,
		BaseUrlNonce:          urlNonce,
		BaseUrlBlindIndex:     urlIdx,
		DisplayNameCiphertext: pendNameCT,
		DisplayNameNonce:      pendNameNonce,
		NextAttemptAt:         nowMs,
		CreatedAt:             nowMs,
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
			enqueued, enqErr := s.enqueueOwnJoinEventIfActiveTx(ctx, q, conv.PublicID, peerID, nowMs)
			if enqErr != nil {
				return nil, false, enqErr
			}
			if enqueued {
				wakeOutbox = true
			}
		}
	}

	ev, evErr := events.InsertTx(ctx, s.store, q, events.GroupUpdated(convProto), nowMs)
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
	peerID int64,
	nowMs int64,
) (bool, error) {
	localKeys, err := q.ListServerKeys(ctx)
	if err != nil {
		return false, fmt.Errorf("list local server keys for own join: %w", err)
	}
	evRows, err := q.ListGroupEventsByGroupID(ctx, groupID)
	if err != nil {
		return false, fmt.Errorf("list group events for own join: %w", err)
	}
	var latestJoin *sqlcgen.GroupEvent
	for i := len(evRows) - 1; i >= 0; i-- {
		if evRows[i].EventType == EventMemberJoined && containsServerKeyID(localKeys, evRows[i].ActorKeyID) {
			latestJoin = &evRows[i]
			break
		}
	}
	if latestJoin == nil || len(latestJoin.InviteProofCiphertext) == 0 {
		return false, nil
	}
	proofBytes, decErr := s.store.DecryptGroupEventInviteProof(latestJoin.EventID, latestJoin.InviteProofCiphertext, latestJoin.InviteProofNonce)
	if decErr != nil {
		s.logger.Error("group: decrypt own join invite_proof failed", "group_id", groupID, "event_id", latestJoin.EventID, "error", decErr)
		return false, fmt.Errorf("decrypt own join invite_proof: %w", decErr)
	}
	var proof wicketv1.GroupInviteProof
	if unmErr := unmarshalDiscardUnknown(proofBytes, &proof); unmErr != nil || proof.GetExpiresAtUnixMs() <= nowMs {
		return false, nil //nolint:nilerr // malformed or expired stored invite proof simply skips re-fanout
	}
	targetBaseURL, decErr := s.store.DecryptGroupEventTargetBaseURL(latestJoin.EventID, latestJoin.TargetBaseUrlCiphertext, latestJoin.TargetBaseUrlNonce)
	if decErr != nil {
		s.logger.Error("group: decrypt own join target_base_url failed", "group_id", groupID, "event_id", latestJoin.EventID, "error", decErr)
		return false, fmt.Errorf("decrypt own join target_base_url: %w", decErr)
	}
	targetDisplayName, decErr := s.store.DecryptGroupEventTargetDisplayName(latestJoin.EventID, latestJoin.TargetDisplayNameCiphertext, latestJoin.TargetDisplayNameNonce)
	if decErr != nil {
		s.logger.Error("group: decrypt own join target_display_name failed", "group_id", groupID, "event_id", latestJoin.EventID, "error", decErr)
		return false, fmt.Errorf("decrypt own join target_display_name: %w", decErr)
	}
	joinReq := &wicketv1.DeliverGroupEventRequest{
		EventId:           latestJoin.EventID,
		GroupId:           latestJoin.GroupID,
		EventType:         latestJoin.EventType,
		ActorKeyId:        latestJoin.ActorKeyID,
		TargetKeyId:       latestJoin.TargetKeyID,
		TargetBaseUrl:     targetBaseURL,
		TargetDisplayName: targetDisplayName,
		EncryptedName:     latestJoin.EncryptedName,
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
	localKey store.ServerKey,
	localDisplayName string,
	nowMs int64,
) (*wicketv1.GroupSnapshot, error) {
	return s.buildSignedSnapshotWithCutoffTx(ctx, q, conv, localKey, localDisplayName, nowMs, false)
}

func (s *Service) buildSignedSnapshotWithCutoffTx(
	ctx context.Context,
	q *sqlcgen.Queries,
	conv sqlcgen.Conversation,
	localKey store.ServerKey,
	localDisplayName string,
	nowMs int64,
	advanceSnapshotAt bool,
) (*wicketv1.GroupSnapshot, error) {
	members, err := q.ListGroupMembersWithDetails(ctx, conv.ID)
	if err != nil {
		return nil, fmt.Errorf("list group members for snapshot: %w", err)
	}
	membersByKeyID := make(map[string]sqlcgen.ListGroupMembersWithDetailsRow, len(members))
	membersByPeerID := make(map[int64]sqlcgen.ListGroupMembersWithDetailsRow, len(members))
	for _, m := range members {
		membersByPeerID[m.PeerID] = m
		if m.KeyID != "" {
			membersByKeyID[m.KeyID] = m
		}
	}
	allPeerKeys, pkErr := q.ListAllPeerKeys(ctx)
	if pkErr != nil {
		return nil, fmt.Errorf("list all peer keys for snapshot: %w", pkErr)
	}
	for _, pk := range allPeerKeys {
		if m, ok := membersByPeerID[pk.PeerID]; ok {
			membersByKeyID[pk.KeyID] = m
		}
	}

	encryptedName := conv.EncryptedName
	var roster []*wicketv1.GroupMemberRef
	var prevSnapshotHash string
	var baseIncluded []string
	snapshotAtMs := nowMs

	baseSnapBytes, decErr := s.store.DecryptConversationBaseSnapshot(conv.PublicID, conv.BaseSnapshotCiphertext, conv.BaseSnapshotNonce)
	if decErr != nil {
		return nil, fmt.Errorf("decrypt conversation base_snapshot: %w", decErr)
	}
	if len(baseSnapBytes) > 0 {
		var curSnap wicketv1.GroupSnapshot
		if unmErr := unmarshalDiscardUnknown(baseSnapBytes, &curSnap); unmErr == nil {
			prevSnapshotHash = cmp.Or(conv.BaseSnapshotHash, curSnap.GetSnapshotHash())
			baseIncluded = curSnap.GetIncludedEventIds()
			if !advanceSnapshotAt && curSnap.GetSnapshotAtUnixMs() > 0 {
				snapshotAtMs = curSnap.GetSnapshotAtUnixMs()
			}
		}

		folded, foldErr := foldConversationTx(ctx, s.store, q, conv, localKey.KeyID, nowMs)
		if foldErr != nil {
			return nil, foldErr
		}
		encryptedName = folded.EncryptedName

		ownRole := conv.OwnRole
		if self, _, ok := rosterLookup(folded, localKey.KeyID); ok {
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
			if sameRosterKey(folded, m.KeyID, localKey.KeyID) || m.KeyID == "" {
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
			keyID := m.KeyID
			if verified, ok := membersByKeyID[m.KeyID]; ok {
				vURL, urlErr := s.store.DecryptPeerBaseURL(verified.BaseUrlBlindIndex, verified.BaseUrlCiphertext, verified.BaseUrlNonce)
				if urlErr != nil {
					return nil, fmt.Errorf("decrypt member %s base_url for snapshot: %w", m.KeyID, urlErr)
				}
				vName, nameErr := s.store.DecryptPeerDisplayName(verified.BaseUrlBlindIndex, verified.DisplayNameCiphertext, verified.DisplayNameNonce)
				if nameErr != nil {
					return nil, fmt.Errorf("decrypt member %s display_name for snapshot: %w", m.KeyID, nameErr)
				}
				baseURL = cmp.Or(vURL, baseURL)
				displayName = cmp.Or(vName, displayName)
				keyID = cmp.Or(verified.KeyID, keyID)
			}
			roster = append(roster, &wicketv1.GroupMemberRef{
				BaseUrl:     baseURL,
				DisplayName: displayName,
				KeyId:       keyID,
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
			vURL, urlErr := s.store.DecryptPeerBaseURL(m.BaseUrlBlindIndex, m.BaseUrlCiphertext, m.BaseUrlNonce)
			if urlErr != nil {
				return nil, fmt.Errorf("decrypt member %s base_url for snapshot: %w", m.KeyID, urlErr)
			}
			vName, nameErr := s.store.DecryptPeerDisplayName(m.BaseUrlBlindIndex, m.DisplayNameCiphertext, m.DisplayNameNonce)
			if nameErr != nil {
				return nil, fmt.Errorf("decrypt member %s display_name for snapshot: %w", m.KeyID, nameErr)
			}
			roster = append(roster, &wicketv1.GroupMemberRef{
				BaseUrl:     vURL,
				DisplayName: vName,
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
		EncryptedName:     encryptedName,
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
	localKey store.ServerKey,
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
	snapCT, snapNonce, encErr := s.store.EncryptConversationBaseSnapshot(conv.PublicID, snapBytes)
	if encErr != nil {
		return fmt.Errorf("encrypt compacted base_snapshot: %w", encErr)
	}
	if updErr := q.UpdateGroupBaseSnapshot(ctx, sqlcgen.UpdateGroupBaseSnapshotParams{
		BaseSnapshotCiphertext: snapCT,
		BaseSnapshotNonce:      snapNonce,
		BaseSnapshotHash:       snap.GetSnapshotHash(),
		UpdatedAt:              nowMs,
		ID:                     conv.ID,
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
	st *store.Store,
	q *sqlcgen.Queries,
	conv sqlcgen.Conversation,
	actorKeyID string,
	nowMs int64,
) (int64, error) {
	ts := nowMs
	baseSnapBytes, decErr := st.DecryptConversationBaseSnapshot(conv.PublicID, conv.BaseSnapshotCiphertext, conv.BaseSnapshotNonce)
	if decErr != nil {
		return 0, fmt.Errorf("decrypt conversation base_snapshot: %w", decErr)
	}
	if len(baseSnapBytes) > 0 {
		var baseSnap wicketv1.GroupSnapshot
		if unmarshalDiscardUnknown(baseSnapBytes, &baseSnap) == nil && baseSnap.GetSnapshotAtUnixMs() >= ts {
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

func (s *Service) signLocalGroupEvent(localKey store.ServerKey, ev *wicketv1.DeliverGroupEventRequest) (*wicketv1.DeliverGroupEventRequest, error) {
	signed, err := peercrypto.SignGroupEvent(s.registry, localKey.SuiteID, localKey.PrivateKey, ev)
	if err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "sign group event: %v", err).WithCause(err)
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
			s.store,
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

func (s *Service) insertGroupEventFromReqTx(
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

	eventID := evReq.GetEventId()
	targetURLCT, targetURLNonce, err := s.store.EncryptGroupEventTargetBaseURL(eventID, evReq.GetTargetBaseUrl())
	if err != nil {
		return fmt.Errorf("encrypt group event target_base_url: %w", err)
	}
	targetNameCT, targetNameNonce, err := s.store.EncryptGroupEventTargetDisplayName(eventID, evReq.GetTargetDisplayName())
	if err != nil {
		return fmt.Errorf("encrypt group event target_display_name: %w", err)
	}
	proofCT, proofNonce, err := s.store.EncryptGroupEventInviteProof(eventID, proofBytes)
	if err != nil {
		return fmt.Errorf("encrypt group event invite_proof: %w", err)
	}

	_, err = q.InsertGroupEvent(ctx, sqlcgen.InsertGroupEventParams{
		EventID:                     eventID,
		GroupID:                     evReq.GetGroupId(),
		EventType:                   evReq.GetEventType(),
		ActorKeyID:                  evReq.GetActorKeyId(),
		TargetKeyID:                 evReq.GetTargetKeyId(),
		TargetBaseUrlCiphertext:     targetURLCT,
		TargetBaseUrlNonce:          targetURLNonce,
		TargetDisplayNameCiphertext: targetNameCT,
		TargetDisplayNameNonce:      targetNameNonce,
		EncryptedName:               evReq.GetEncryptedName(),
		SuccessorKeyID:              evReq.GetSuccessorKeyId(),
		InviteID:                    inviteID,
		InviteProofCiphertext:       proofCT,
		InviteProofNonce:            proofNonce,
		EventSignature:              evReq.GetEventSignature(),
		TimestampUnixMs:             evReq.GetTimestampUnixMs(),
		ReceivedAt:                  receivedAtMs,
	})
	return err
}

func requireActiveGroupMemberTx(ctx context.Context, q *sqlcgen.Queries, convPublicID string) (sqlcgen.Conversation, error) {
	conv, err := q.GetConversationByPublicID(ctx, convPublicID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return sqlcgen.Conversation{}, connect.NewError(connect.CodeNotFound, "group conversation not found")
		}
		return sqlcgen.Conversation{}, fmt.Errorf("lookup group conversation: %w", err)
	}
	if conv.Kind != "group" {
		return sqlcgen.Conversation{}, connect.NewError(connect.CodeInvalidArgument, "conversation is not a group")
	}
	if conv.LeftAt.Valid {
		return sqlcgen.Conversation{}, connect.NewError(connect.CodeFailedPrecondition, "you are no longer a member of this group")
	}
	if !IsValidActiveRole(conv.OwnRole) {
		slog.Warn("group: active conversation has invalid materialized own_role",
			"conversation_id", conv.PublicID,
			"own_role", conv.OwnRole,
		)
		return sqlcgen.Conversation{}, connect.NewError(connect.CodeFailedPrecondition, "group membership role is not active")
	}
	return conv, nil
}

func requireActiveGroupAdminOrOwnerTx(ctx context.Context, q *sqlcgen.Queries, convPublicID string) (sqlcgen.Conversation, error) {
	conv, err := requireActiveGroupMemberTx(ctx, q, convPublicID)
	if err != nil {
		return sqlcgen.Conversation{}, err
	}
	if !isAdminOrOwner(conv.OwnRole) {
		return sqlcgen.Conversation{}, connect.NewError(connect.CodePermissionDenied, "only group owners or admins can perform this action")
	}
	return conv, nil
}

func requireActiveGroupOwnerTx(ctx context.Context, q *sqlcgen.Queries, convPublicID string) (sqlcgen.Conversation, error) {
	conv, err := requireActiveGroupMemberTx(ctx, q, convPublicID)
	if err != nil {
		return sqlcgen.Conversation{}, err
	}
	if conv.OwnRole != RoleOwner {
		return sqlcgen.Conversation{}, connect.NewError(connect.CodePermissionDenied, "only the group owner can perform this action")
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

func groupInviteProtoFromPlaintext(
	row sqlcgen.GroupInvite,
	inviterDisplayName string,
	inviteeDisplayName string,
	inviterBaseURL string,
	inviteeBaseURL string,
	snap *wicketv1.GroupSnapshot,
	nowMs int64,
) *wicketv1.GroupInvite {
	status := row.Status
	if status == InviteStatusPending && row.ExpiresAt <= nowMs {
		status = InviteStatusExpired
	}
	out := &wicketv1.GroupInvite{
		InviteId:           row.InviteID,
		GroupId:            row.GroupID,
		EncryptedName:      row.EncryptedName,
		Direction:          row.Direction,
		InviterDisplayName: inviterDisplayName,
		InviterBaseUrl:     inviterBaseURL,
		InviteeDisplayName: inviteeDisplayName,
		InviteeBaseUrl:     inviteeBaseURL,
		Status:             status,
		CreatedAtUnixMs:    row.CreatedAt,
		ExpiresAtUnixMs:    row.ExpiresAt,
	}
	if len(row.EncryptedMetadataKey) > 0 {
		var metaKey wicketv1.EncryptedPayload
		if unmarshalDiscardUnknown(row.EncryptedMetadataKey, &metaKey) == nil {
			out.EncryptedMetadataKey = &metaKey
		}
	}
	if snap != nil {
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

func (s *Service) groupInviteRowToProto(row sqlcgen.GroupInvite, nowMs int64) (*wicketv1.GroupInvite, error) {
	inviterDisplayName, err := s.store.DecryptGroupInviteInviterDisplayName(row.InviteID, row.InviterDisplayNameCiphertext, row.InviterDisplayNameNonce)
	if err != nil {
		return nil, fmt.Errorf("decrypt group invite %s inviter_display_name: %w", row.InviteID, err)
	}
	inviteeDisplayName, err := s.store.DecryptGroupInviteInviteeDisplayName(row.InviteID, row.InviteeDisplayNameCiphertext, row.InviteeDisplayNameNonce)
	if err != nil {
		return nil, fmt.Errorf("decrypt group invite %s invitee_display_name: %w", row.InviteID, err)
	}
	inviterBaseURL, err := s.store.DecryptGroupInviteInviterBaseURL(row.InviteID, row.InviterBaseUrlCiphertext, row.InviterBaseUrlNonce)
	if err != nil {
		return nil, fmt.Errorf("decrypt group invite %s inviter_base_url: %w", row.InviteID, err)
	}
	inviteeBaseURL, err := s.store.DecryptGroupInviteInviteeBaseURL(row.InviteID, row.InviteeBaseUrlCiphertext, row.InviteeBaseUrlNonce)
	if err != nil {
		return nil, fmt.Errorf("decrypt group invite %s invitee_base_url: %w", row.InviteID, err)
	}
	snapBytes, err := s.store.DecryptGroupInviteSnapshot(row.InviteID, row.SnapshotCiphertext, row.SnapshotNonce)
	if err != nil {
		return nil, fmt.Errorf("decrypt group invite %s snapshot: %w", row.InviteID, err)
	}
	var snap *wicketv1.GroupSnapshot
	var parsed wicketv1.GroupSnapshot
	if len(snapBytes) > 0 && unmarshalDiscardUnknown(snapBytes, &parsed) == nil {
		snap = &parsed
	}
	return groupInviteProtoFromPlaintext(row, inviterDisplayName, inviteeDisplayName, inviterBaseURL, inviteeBaseURL, snap, nowMs), nil
}

func (s *Service) loadActiveServerKey(ctx context.Context) (store.ServerKey, error) {
	row, err := s.store.Reader().GetActiveServerKey(ctx)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return store.ServerKey{}, connect.NewError(connect.CodeFailedPrecondition, "server signing key is not initialized")
		}
		return store.ServerKey{}, connect.Errorf(connect.CodeInternal, "load active server key: %v", err).WithCause(err)
	}
	key, decErr := s.store.DecryptServerKey(row)
	if decErr != nil {
		return store.ServerKey{}, connect.Errorf(connect.CodeInternal, "decrypt active server key: %v", decErr).WithCause(decErr)
	}
	return key, nil
}

func (s *Service) loadLocalDisplayName(ctx context.Context) (string, error) {
	ident, err := s.store.Reader().GetServerIdentity(ctx)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return "", connect.Errorf(connect.CodeInternal, "load server identity: %v", err).WithCause(err)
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
	return connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
}
