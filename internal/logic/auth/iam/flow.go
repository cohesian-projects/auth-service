package iam

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/cohesian-projects/auth-service/internal/logic/auth"
)

const FlowLifetime = 10 * time.Minute

type Flows struct{ Store FlowStore }

func (f Flows) Start(ctx context.Context, provider Provider, operation Operation) (Flow, string, string, error) {
	if operation != Register && operation != Authenticate {
		return Flow{}, "", "", ErrInvalidInput
	}
	state, browser := auth.RandomCode(32), auth.RandomCode(32)
	flow := Flow{Provider: provider, Operation: operation, Nonce: auth.RandomCode(32), PKCE: auth.RandomCode(32)}
	now := time.Now()
	err := f.Store.SaveFlow(ctx, flow, digest(state), digest(browser), now, now.Add(FlowLifetime))
	return flow, state, browser, err
}

func (f Flows) Finish(ctx context.Context, provider Provider, state, browser string) (Flow, error) {
	if len(state) != 43 || len(browser) != 43 {
		return Flow{}, ErrInvalidCredentials
	}
	flow, err := f.Store.ConsumeFlow(ctx, provider, digest(state), digest(browser), time.Now())
	if errors.Is(err, ErrFlowUnavailable) {
		return Flow{}, ErrInvalidCredentials
	}
	return flow, err
}

func digest(value string) [32]byte { return sha256.Sum256([]byte(value)) }
