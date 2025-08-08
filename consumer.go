package hmacauth

import (
	"errors"
	"sync"
)

// Consumer 表示一个调用方
type Consumer struct {
	KeyID     string
	SecretKey string
	Metadata  map[string]any
}

// ConsumerStore 简易内存存储
type ConsumerStore struct {
	mu        sync.RWMutex
	consumers map[string]*Consumer
}

func NewConsumerStore() *ConsumerStore {
	return &ConsumerStore{
		consumers: make(map[string]*Consumer),
	}
}

func (s *ConsumerStore) Add(c *Consumer) error {
	if c == nil || c.KeyID == "" || c.SecretKey == "" {
		return errors.New("invalid consumer")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.consumers[c.KeyID] = c
	return nil
}

func (s *ConsumerStore) Get(keyID string) (*Consumer, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.consumers[keyID]
	return c, ok
}
