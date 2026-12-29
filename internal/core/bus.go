package core

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

type subscription struct {
	id      uint64
	handler func(context.Context, Event)
}

// Bus is a thread-safe synchronous EventBus implementation.
// Handlers are invoked on a snapshot of current subscribers so handlers may safely
// subscribe or unsubscribe during dispatch without deadlocking.
type Bus struct {
	mu     sync.RWMutex
	subs   map[EventType][]subscription
	nextID atomic.Uint64
	eventN atomic.Uint64
}

func NewBus() *Bus {
	return &Bus{
		subs: make(map[EventType][]subscription),
	}
}

func (b *Bus) Publish(ctx context.Context, ev Event) {
	if ev.ID == "" {
		ev.ID = fmt.Sprintf("ev-%d", b.eventN.Add(1))
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}

	b.mu.RLock()
	matched := make([]subscription, 0, len(b.subs[ev.Type])+len(b.subs[EventWildcard]))
	matched = append(matched, b.subs[ev.Type]...)
	if ev.Type != EventWildcard {
		matched = append(matched, b.subs[EventWildcard]...)
	}
	b.mu.RUnlock()

	for _, sub := range matched {
		sub.handler(ctx, ev)
	}
}

func (b *Bus) Subscribe(evType EventType, handler func(context.Context, Event)) func() {
	if handler == nil {
		return func() {}
	}
	id := b.nextID.Add(1)
	b.mu.Lock()
	b.subs[evType] = append(b.subs[evType], subscription{id: id, handler: handler})
	b.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			list := b.subs[evType]
			for i, s := range list {
				if s.id == id {
					list[i] = list[len(list)-1]
					list[len(list)-1] = subscription{}
					b.subs[evType] = list[:len(list)-1]
					break
				}
			}
		})
	}
}
