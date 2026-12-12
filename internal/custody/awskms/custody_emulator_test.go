//go:build emulator

package awskms_test

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/leniva-ab/identity-broker/internal/awsx/emutest"
	"github.com/leniva-ab/identity-broker/internal/contracttest"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/custody/awskms"
)

func TestCustodyContract_Emulator(t *testing.T) {
	cfg := emutest.Config(t)
	c := kms.NewFromConfig(cfg)
	// The emulator is fresh per make run, so the suite's fixed refs do not collide.
	contracttest.RunKeyCustody(t, func(t *testing.T) (core.KeyCustody, func(string)) {
		return awskms.New(cfg), func(ref string) {
			key, err := c.CreateKey(context.Background(), &kms.CreateKeyInput{
				Origin: types.OriginTypeExternal, KeySpec: types.KeySpecRsa2048, KeyUsage: types.KeyUsageTypeSignVerify,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.CreateAlias(context.Background(), &kms.CreateAliasInput{
				AliasName: aws.String("alias/" + ref), TargetKeyId: key.KeyMetadata.KeyId,
			}); err != nil {
				t.Fatal(err)
			}
		}
	})
}
