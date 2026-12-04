package iam

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/cohesian-projects/auth-service/internal/infra"
)

const FlowLifetime = 10 * time.Minute

type Flows struct{ Store infra.FlowStore }

func (f Flows) Start(ctx context.Context, provider infra.Provider, operation infra.Operation) (infra.Flow, string, string, error) {
	if operation != infra.Register && operation != infra.Authenticate {
		return infra.Flow{}, "", "", ErrInvalidInput
	}
	state, browser := RandomCode(32), RandomCode(32)
	flow := infra.Flow{Provider: provider, Operation: operation, Nonce: RandomCode(32), PKCE: RandomCode(32)}
	now := time.Now()
	err := f.Store.SaveFlow(ctx, flow, digest(state), digest(browser), now, now.Add(FlowLifetime))
	return flow, state, browser, err
}

func (f Flows) Finish(ctx context.Context, provider infra.Provider, state, browser string) (infra.Flow, error) {
	if len(state) != 43 || len(browser) != 43 {
		return infra.Flow{}, ErrInvalidCredentials
	}
	flow, err := f.Store.ConsumeFlow(ctx, provider, digest(state), digest(browser), time.Now())
	if errors.Is(err, infra.ErrFlowUnavailable) {
		return infra.Flow{}, ErrInvalidCredentials
	}
	return flow, err
}

func digest(value string) [32]byte { return sha256.Sum256([]byte(value)) }
