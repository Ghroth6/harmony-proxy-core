package tunnel

import "context"

func (r *Run) BeginWork() (context.Context, func(), bool) {
	if !r.enter() {
		return r.ctx, nil, false
	}
	return r.ctx, r.leave, true
}
