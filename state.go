package main

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/GarlandQian/cpa-plugin-veil/internal/detect"
	"github.com/GarlandQian/cpa-plugin-veil/internal/mask"
	"github.com/GarlandQian/cpa-plugin-veil/internal/records"
	"github.com/GarlandQian/cpa-plugin-veil/internal/roundtrip"
	"github.com/GarlandQian/cpa-plugin-veil/internal/vault"
)

const sentFlushInterval = 30 * time.Second

// pluginInstance owns state until the host calls shutdown. Configuration
// views share its Vault, Sent forms, Round trips and records; close ends them
// all.
// The runtime drains calls before closing the instance.
type pluginInstance struct {
	mu          sync.Mutex
	closed      bool
	dir         string
	key         []byte
	explicitKey bool
	shadowNoted bool
	vault       *vault.Vault
	masker      *mask.Masker
	trips       *roundtrip.Trips
	records     *records.Store
	telemetry   *telemetry
	alerts      *alertDispatcher
	stopSent    chan struct{}
	sentWG      sync.WaitGroup
}

func (i *pluginInstance) configureMasking(dir string, key []byte, d *detect.Detector, actions map[string]mask.Action) error {
	if i.vault != nil {
		if len(key) > 0 {
			if !bytes.Equal(key, i.key) {
				return fmt.Errorf("changing the veil key requires a CPA restart, or a full disable and re-enable of the plugin")
			}
		} else if i.explicitKey || i.dir != dir {
			return fmt.Errorf("changing the veil key source requires a CPA restart, or a full disable and re-enable of the plugin")
		}
		if dir != i.dir && i.masker != nil {
			_ = i.masker.SetSentDir(dir)
		}
		if dir != "" {
			i.startSentFlusher()
		}
		if i.telemetry != nil {
			i.telemetry.lastReconfiguredAt.Store(time.Now().UTC().UnixNano())
		}
	} else {
		if len(key) == 0 {
			key = placeholderKey(dir)
		}
		i.key = bytes.Clone(key)
		i.vault = vault.New(key, vault.DefaultLimit)
		i.masker = mask.New(d, i.vault)
		if dir != "" {
			if err := i.masker.LoadSent(dir); err != nil {
				pluginLog(context.Background(), logLevelWarn, "veil could not load "+mask.SentFile+"; starting with empty Sent forms: "+err.Error(), map[string]any{"error": err.Error()})
			}
			i.startSentFlusher()
		}
		i.telemetry = newTelemetry()
		i.alerts = newAlertDispatcher()
		i.trips = roundtrip.New(i.vault)
		i.trips.SetOnSettle(i.telemetry.recordSettle)
	}
	i.dir = dir
	i.masker = i.masker.WithPolicy(d, actions)
	return nil
}

func (i *pluginInstance) startSentFlusher() {
	if i.stopSent != nil || i.masker == nil {
		return
	}
	stop := make(chan struct{})
	m := i.masker
	i.stopSent = stop
	i.sentWG.Add(1)
	go func() {
		defer i.sentWG.Done()
		ticker := time.NewTicker(sentFlushInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				_ = m.FlushSent()
			case <-stop:
				return
			}
		}
	}()
}

func (i *pluginInstance) close() {
	i.mu.Lock()
	if i.closed {
		i.mu.Unlock()
		return
	}
	i.closed = true
	stopSent := i.stopSent
	m := i.masker
	rec := i.records
	trips := i.trips
	alerts := i.alerts
	i.stopSent = nil
	i.mu.Unlock()

	if stopSent != nil {
		close(stopSent)
		i.sentWG.Wait()
	}
	if m != nil {
		_ = m.FlushSent()
	}
	if alerts != nil {
		alerts.close()
	}
	if rec != nil {
		rec.BeginDrain()
	}
	if trips != nil {
		trips.Close()
	}
	if rec != nil {
		rec.Close()
	}
	i.mu.Lock()
	i.key, i.vault, i.masker, i.trips, i.records, i.alerts = nil, nil, nil, nil, nil, nil
	i.mu.Unlock()
}

// placeholderKey loads the key from the plugin directory. Without a usable
// directory Veil still masks, under a key that changes on every restart.
func placeholderKey(pluginDir string) []byte {
	if pluginDir != "" {
		key, err := vault.LoadOrCreateKey(pluginDir)
		if err == nil {
			return key
		}
		pluginLog(context.Background(), logLevelError, "veil cannot keep its placeholder key, placeholders will change on restart; set plugins.configs.veil.key: "+err.Error(), map[string]any{
			"error": err.Error(),
		})
	} else {
		pluginLog(context.Background(), logLevelWarn, "veil has no persistent directory for its placeholder key; using an in-memory key, placeholders will change on restart; set plugins.configs.veil.key or base_dir", nil)
	}
	return vault.NewEphemeralKey()
}
