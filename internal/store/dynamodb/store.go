// Package dynamodb is a core.StateStore on one DynamoDB table.
//
// The table has a single string hash key "pk" and is created by the operator's
// infrastructure code. Item kinds share it through the pk prefix: "<kind>#..." for
// reservations, "reg#..." and "app#..." for registrations and "onb#..." for onboarding states.
package dynamodb

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/leniva-ab/identity-broker/internal/awsx"
	"github.com/leniva-ab/identity-broker/internal/core"
)

const (
	// maxPlainKey is the longest key stored as is; DynamoDB allows 2048 bytes for a hash key.
	maxPlainKey = 512
	// maxAttempts bounds retries of a registration write that raced another writer.
	maxAttempts = 20
	// ttlGrace keeps an expired item readable a little past its expiry before DynamoDB TTL may drop it.
	ttlGrace = time.Hour
)

// Store implements core.StateStore.
type Store struct {
	client *dynamodb.Client
	table  string
	prefix string
	now    func() time.Time
}

var _ core.StateStore = (*Store)(nil)

// Option configures a Store.
type Option func(*Store)

// WithClock sets the time source Reserve compares expiry against; nil keeps time.Now.
func WithClock(now func() time.Time) Option {
	return func(s *Store) {
		if now != nil {
			s.now = now
		}
	}
}

// WithPrefix prepends p to every key, so several deployments or test cases can share a table.
func WithPrefix(p string) Option { return func(s *Store) { s.prefix = p } }

// New creates a Store on table from an SDK config.
func New(cfg aws.Config, table string, opts ...Option) *Store {
	return NewWithClient(dynamodb.NewFromConfig(cfg), table, opts...)
}

// NewWithClient wraps an existing client.
func NewWithClient(c *dynamodb.Client, table string, opts ...Option) *Store {
	s := &Store{client: c, table: table, now: time.Now}
	for _, o := range opts {
		o(s)
	}
	return s
}

type attrs = map[string]types.AttributeValue

func str(v string) types.AttributeValue { return &types.AttributeValueMemberS{Value: v} }
func num(v int64) types.AttributeValue {
	return &types.AttributeValueMemberN{Value: strconv.FormatInt(v, 10)}
}
func pk(v string) attrs { return attrs{"pk": str(v)} }

func getS(a attrs, k string) string {
	if v, ok := a[k].(*types.AttributeValueMemberS); ok {
		return v.Value
	}
	return ""
}

func getN(a attrs, k string) int64 {
	if v, ok := a[k].(*types.AttributeValueMemberN); ok {
		n, _ := strconv.ParseInt(v.Value, 10, 64)
		return n
	}
	return 0
}

func getBool(a attrs, k string) bool {
	v, ok := a[k].(*types.AttributeValueMemberBOOL)
	return ok && v.Value
}

func validPart(s string) bool { return s != "" && !strings.Contains(s, "#") }

// keyPart keeps short keys readable and hashes long ones; the two forms use different
// markers so a crafted short key can never alias a hashed one.
func keyPart(key string) string {
	if len(key) <= maxPlainKey {
		return "p#" + key
	}
	sum := sha256.Sum256([]byte(key))
	return "h#" + hex.EncodeToString(sum[:])
}

func hashed(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func (s *Store) regPK(ownerID int64, role string) (string, error) {
	if !validPart(role) {
		return "", fmt.Errorf("invalid role %q", role)
	}
	return s.prefix + "reg#" + strconv.FormatInt(ownerID, 10) + "#" + role, nil
}

func appPK(appID int64) string { return "app#" + strconv.FormatInt(appID, 10) }

func ttl(t time.Time) types.AttributeValue { return num(t.Add(ttlGrace).Unix()) }

// Reserve claims (kind, key) until expiresAt with one conditional write.
func (s *Store) Reserve(ctx context.Context, kind, key string, expiresAt time.Time) (bool, error) {
	if !validPart(kind) {
		return false, fmt.Errorf("invalid reserve kind %q", kind)
	}
	_, err := s.client.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: &s.table,
		Item: attrs{
			"pk": str(s.prefix + kind + "#" + keyPart(key)), "expires_at": num(expiresAt.UnixNano()), "ttl": ttl(expiresAt),
		},
		ConditionExpression:       aws.String("attribute_not_exists(pk) OR expires_at < :now"),
		ExpressionAttributeValues: attrs{":now": num(s.now().UnixNano())},
	})
	if awsx.Code(err) == "ConditionalCheckFailedException" {
		return false, nil
	}
	if err != nil {
		return false, awsx.Wrap("dynamodb reserve", err)
	}
	return true, nil
}

// Release deletes the reservation of (kind, key).
func (s *Store) Release(ctx context.Context, kind, key string) error {
	if !validPart(kind) {
		return fmt.Errorf("invalid reserve kind %q", kind)
	}
	_, err := s.client.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName: &s.table, Key: pk(s.prefix + kind + "#" + keyPart(key)),
	})
	if err != nil {
		return awsx.Wrap("dynamodb release", err)
	}
	return nil
}

func regItem(r core.Registration, id string) attrs {
	return attrs{
		"pk": str(id), "owner_id": num(r.OwnerID), "role": str(r.Role), "app_id": num(r.AppID),
		"client_id": str(r.ClientID), "slug": str(r.Slug), "key_ref": str(r.KeyRef), "status": str(r.Status),
	}
}

func decodeReg(a attrs) core.Registration {
	return core.Registration{
		OwnerID: getN(a, "owner_id"), Role: getS(a, "role"), AppID: getN(a, "app_id"),
		ClientID: getS(a, "client_id"), Slug: getS(a, "slug"), KeyRef: getS(a, "key_ref"), Status: getS(a, "status"),
	}
}

func (s *Store) get(ctx context.Context, key string) (attrs, error) {
	out, err := s.client.GetItem(ctx, &dynamodb.GetItemInput{TableName: &s.table, Key: pk(key), ConsistentRead: aws.Bool(true)})
	if err != nil {
		return nil, err
	}
	return out.Item, nil
}

// errAppTaken marks an App ID that already belongs to another (owner, role).
var errAppTaken = errors.New("app id already registered under another owner or role")

// PutRegistration writes the registration and its App ID index item in one transaction.
func (s *Store) PutRegistration(ctx context.Context, r core.Registration) error {
	id, err := s.regPK(r.OwnerID, r.Role)
	if err != nil {
		return err
	}
	for attempt := 0; attempt < maxAttempts; attempt++ {
		err = s.putRegistrationOnce(ctx, r, id)
		if err == nil {
			return nil
		}
		if errors.Is(err, errAppTaken) {
			return fmt.Errorf("app id %d already registered under another owner or role", r.AppID)
		}
		if !errors.Is(err, errRetry) {
			return awsx.Wrap("dynamodb put registration", err)
		}
	}
	return awsx.Wrap("dynamodb put registration", fmt.Errorf("gave up after %d conflicting attempts: %w", maxAttempts, core.ErrUnavailable))
}

var errRetry = errors.New("retry")

func (s *Store) putRegistrationOnce(ctx context.Context, r core.Registration, id string) error {
	oldItem, err := s.get(ctx, id)
	if err != nil {
		return err
	}
	// The registration condition pins what was read, so a concurrent rotation forces a retry.
	regPut := &types.Put{TableName: &s.table, Item: regItem(r, id)}
	oldApp := int64(-1)
	if len(oldItem) == 0 {
		regPut.ConditionExpression = aws.String("attribute_not_exists(pk)")
	} else {
		oldApp = getN(oldItem, "app_id")
		regPut.ConditionExpression = aws.String("app_id = :old")
		regPut.ExpressionAttributeValues = attrs{":old": num(oldApp)}
	}
	items := []types.TransactWriteItem{
		{Put: regPut},
		{Put: &types.Put{
			TableName: &s.table, Item: attrs{"pk": str(s.prefix + appPK(r.AppID)), "reg": str(id)},
			ConditionExpression:       aws.String("attribute_not_exists(pk) OR reg = :reg"),
			ExpressionAttributeValues: attrs{":reg": str(id)},
		}},
	}
	if oldApp != -1 && oldApp != r.AppID {
		items = append(items, types.TransactWriteItem{Delete: &types.Delete{
			TableName: &s.table, Key: pk(s.prefix + appPK(oldApp)),
			ConditionExpression:       aws.String("attribute_not_exists(pk) OR reg = :reg"),
			ExpressionAttributeValues: attrs{":reg": str(id)},
		}})
	}
	_, err = s.client.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{TransactItems: items})
	var tc *types.TransactionCanceledException
	if !errors.As(err, &tc) {
		return err
	}
	for i, reason := range tc.CancellationReasons {
		switch aws.ToString(reason.Code) {
		case "ConditionalCheckFailed":
			if i == 1 {
				return errAppTaken
			}
			return errRetry
		case "TransactionConflict", "ThrottlingError", "ProvisionedThroughputExceeded":
			return errRetry
		}
	}
	return err
}

// DeleteRegistration removes the registration and its App ID index item in one transaction.
func (s *Store) DeleteRegistration(ctx context.Context, ownerID int64, role string) error {
	id, err := s.regPK(ownerID, role)
	if err != nil {
		return err
	}
	for attempt := 0; attempt < maxAttempts; attempt++ {
		err = s.deleteRegistrationOnce(ctx, id)
		if err == nil {
			return nil
		}
		if !errors.Is(err, errRetry) {
			return awsx.Wrap("dynamodb delete registration", err)
		}
	}
	return awsx.Wrap("dynamodb delete registration", fmt.Errorf("gave up after %d conflicting attempts: %w", maxAttempts, core.ErrUnavailable))
}

func (s *Store) deleteRegistrationOnce(ctx context.Context, id string) error {
	item, err := s.get(ctx, id)
	if err != nil {
		return err
	}
	if len(item) == 0 {
		return nil
	}
	app := getN(item, "app_id")
	_, err = s.client.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{TransactItems: []types.TransactWriteItem{
		{Delete: &types.Delete{
			TableName: &s.table, Key: pk(id),
			ConditionExpression:       aws.String("app_id = :app"),
			ExpressionAttributeValues: attrs{":app": num(app)},
		}},
		{Delete: &types.Delete{
			TableName: &s.table, Key: pk(s.prefix + appPK(app)),
			ConditionExpression:       aws.String("attribute_not_exists(pk) OR reg = :reg"),
			ExpressionAttributeValues: attrs{":reg": str(id)},
		}},
	}})
	var tc *types.TransactionCanceledException
	if !errors.As(err, &tc) {
		return err
	}
	for _, reason := range tc.CancellationReasons {
		switch aws.ToString(reason.Code) {
		case "ConditionalCheckFailed", "TransactionConflict", "ThrottlingError", "ProvisionedThroughputExceeded":
			return errRetry
		}
	}
	return err
}

func (s *Store) GetRegistration(ctx context.Context, ownerID int64, role string) (core.Registration, bool, error) {
	id, err := s.regPK(ownerID, role)
	if err != nil {
		return core.Registration{}, false, nil
	}
	a, err := s.get(ctx, id)
	if err != nil {
		return core.Registration{}, false, awsx.Wrap("dynamodb get registration", err)
	}
	if len(a) == 0 {
		return core.Registration{}, false, nil
	}
	return decodeReg(a), true, nil
}

func (s *Store) GetRegistrationByAppID(ctx context.Context, appID int64) (core.Registration, bool, error) {
	// A rotation can move the App ID between the two reads; the second read confirms it.
	for attempt := 0; attempt < 3; attempt++ {
		idx, err := s.get(ctx, s.prefix+appPK(appID))
		if err != nil {
			return core.Registration{}, false, awsx.Wrap("dynamodb get registration by app id", err)
		}
		if len(idx) == 0 {
			return core.Registration{}, false, nil
		}
		a, err := s.get(ctx, getS(idx, "reg"))
		if err != nil {
			return core.Registration{}, false, awsx.Wrap("dynamodb get registration by app id", err)
		}
		if len(a) != 0 && getN(a, "app_id") == appID {
			return decodeReg(a), true, nil
		}
	}
	return core.Registration{}, false, nil
}

func onbPK(state string) string { return "onb#" + hashed(state) }

func (s *Store) PutOnboardingState(ctx context.Context, st core.OnboardingState) error {
	if st.State == "" {
		return errors.New("onboarding state is empty")
	}
	_, err := s.client.PutItem(ctx, &dynamodb.PutItemInput{TableName: &s.table, Item: attrs{
		"pk": str(s.prefix + onbPK(st.State)), "state": str(st.State), "owner_id": num(st.OwnerID),
		"owner_login": str(st.OwnerLogin), "role": str(st.Role), "rotate": &types.AttributeValueMemberBOOL{Value: st.Rotate},
		"key_ref": str(st.KeyRef), "expires_at": num(st.ExpiresAt.UnixNano()), "ttl": ttl(st.ExpiresAt),
	}})
	return awsx.Wrap("dynamodb put onboarding state", err)
}

func decodeState(a attrs) core.OnboardingState {
	return core.OnboardingState{
		State: getS(a, "state"), OwnerID: getN(a, "owner_id"), OwnerLogin: getS(a, "owner_login"),
		Role: getS(a, "role"), Rotate: getBool(a, "rotate"), KeyRef: getS(a, "key_ref"),
		ExpiresAt: time.Unix(0, getN(a, "expires_at")).UTC(),
	}
}

// ConsumeOnboardingState deletes the item in one call and reads what it held, so only one
// caller sees it; the state is burned even when it has expired.
func (s *Store) ConsumeOnboardingState(ctx context.Context, state string, now time.Time) (core.OnboardingState, bool, error) {
	out, err := s.client.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName: &s.table, Key: pk(s.prefix + onbPK(state)), ReturnValues: types.ReturnValueAllOld,
	})
	if err != nil {
		return core.OnboardingState{}, false, awsx.Wrap("dynamodb consume onboarding state", err)
	}
	if len(out.Attributes) == 0 {
		return core.OnboardingState{}, false, nil
	}
	st := decodeState(out.Attributes)
	if st.ExpiresAt.Before(now) {
		return core.OnboardingState{}, false, nil
	}
	return st, true, nil
}

func (s *Store) PeekOnboardingState(ctx context.Context, state string, now time.Time) (core.OnboardingState, bool, error) {
	a, err := s.get(ctx, s.prefix+onbPK(state))
	if err != nil {
		return core.OnboardingState{}, false, awsx.Wrap("dynamodb peek onboarding state", err)
	}
	if len(a) == 0 {
		return core.OnboardingState{}, false, nil
	}
	st := decodeState(a)
	if st.ExpiresAt.Before(now) {
		return core.OnboardingState{}, false, nil
	}
	return st, true, nil
}
