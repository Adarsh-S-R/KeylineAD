//go:build race

package model

// raceEnabled is true under -race, where sync.Pool drops items and allocation counts mean little.
const raceEnabled = true
