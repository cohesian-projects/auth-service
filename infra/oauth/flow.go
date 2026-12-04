package oauth

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/cohesian-projects/auth-service/module/iam"
)

type Operation string

const (
	Register     Operation = "register"
	Authenticate Operation = "authenticate"
	FlowLifetime           = 10 * time.Minute
)

type Flow struct {
	Provider  iam.Provider
	Operation Operation
	Nonce     string
	PKCE      string
}

type FlowStore interface {
	SaveFlow(context.Context, Flow, [32]byte, [32]byte, time.Time, time.Time) error
	ConsumeFlow(context.Context, iam.Provider, [32]byte, [32]byte, time.Time) (Flow, error)
}

type Flows struct{ Store FlowStore }

func (f Flows) Start(ctx context.Context, provider iam.Provider, operation Operation) (Flow, string, string, error) {
	if operation != Register && operation != Authenticate {
		return Flow{}, "", "", iam.ErrInvalidInput
	}
	state, browser := iam.RandomCode(32), iam.RandomCode(32)
	flow := Flow{Provider: provider, Operation: operation, Nonce: iam.RandomCode(32), PKCE: iam.RandomCode(32)}
	now := time.Now()
	err := f.Store.SaveFlow(ctx, flow, digest(state), digest(browser), now, now.Add(FlowLifetime))
	return flow, state, browser, err
}

func (f Flows) Finish(ctx context.Context, provider iam.Provider, state, browser string) (Flow, error) {
	if len(state) != 43 || len(browser) != 43 {
		return Flow{}, iam.ErrInvalidCredentials
	}
	return f.Store.ConsumeFlow(ctx, provider, digest(state), digest(browser), time.Now())
}

func digest(value string) [32]byte { return sha256.Sum256([]byte(value)) }
