package events

import "time"

func SetRecheckTick(s *Service, d time.Duration) {
	s.recheckTick = d
}
