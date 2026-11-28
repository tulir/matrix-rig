// Copyright (c) 2025 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
	flag "maunium.net/go/mauflag"
	"maunium.net/go/mautrix/id"
)

type CreatePDU struct {
	AuthEvents     []string        `json:"auth_events"`
	PrevEvents     []string        `json:"prev_events"`
	Depth          int             `json:"depth"`
	Hashes         *Hashes         `json:"hashes,omitempty"`
	OriginServerTS int64           `json:"origin_server_ts"`
	Sender         id.UserID       `json:"sender"`
	StateKey       string          `json:"state_key"`
	Type           string          `json:"type"`
	Content        json.RawMessage `json:"content"`
}

type Hashes struct {
	SHA256 string `json:"sha256"`
}

var timestamp = flag.MakeFull("t", "timestamp", "Timestamp of the create event (defaults to current time)", strconv.FormatInt(time.Now().UnixMilli(), 10)).Int64()
var creator = flag.MakeFull("u", "user_id", "User ID of the room creator", "").String()
var prefix = flag.MakeFull("p", "prefix", "Prefix for the room ID", "").String()
var createContent = flag.MakeFull("c", "content", "Create event content", `{"room_version":"12"}`).String()
var deviceIndex = flag.MakeFull("d", "device", "OpenCL device index (-1 automatically prefers a GPU)", "-1").Int()
var listDevices = flag.MakeFull("", "list-devices", "List OpenCL devices and exit", "false").Bool()
var batchLimit = flag.MakeFull("b", "batch-size", "Maximum candidates per OpenCL dispatch (batch size adapts to device speed)", "67108864").Uint32()
var profile = flag.MakeFull("", "profile", "Report OpenCL kernel timing alongside progress", "false").Bool()
var indexStart = flag.MakeFull("i", "index-start", "Starting value of the upper 16 nonce bits (0-65535)", "0").Uint16()
var logInterval = flag.MakeFull("l", "log-interval", "Minimum candidates between status updates (at most once per second)", "1000000").Uint32()
var maxSeconds = flag.MakeFull("m", "max-seconds", "Search time limit in seconds, excluding kernel compilation (-1 for unlimited)", "30").Int()
var wantHelp, _ = flag.MakeHelpFlag()

func main() { os.Exit(run()) }

func run() int {
	flag.SetHelpTitles("matrix-rig - Vanity Room ID generator for Matrix using OpenCL.",
		"matrix-rig [-h] [--list-devices] [--profile] [-d device] [-t timestamp] [-u user_id] [-p prefix] [-c creation_content] [-b batch_size] [-i index_start] [-l log_interval] [-m max_seconds]")
	if err := flag.Parse(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		flag.PrintHelp()
		return 3
	} else if *wantHelp {
		flag.PrintHelp()
		return 0
	}
	if !*listDevices {
		if _, _, err := id.UserID(*creator).Parse(); err != nil {
			fmt.Fprintln(os.Stderr, "Invalid user ID:", *creator)
			return 4
		}
		if err := validatePrefix(*prefix); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 4
		}
		if *batchLimit == 0 || *logInterval == 0 {
			fmt.Fprintln(os.Stderr, "Batch size and log interval must be greater than zero")
			return 4
		}
		if int64(*maxSeconds) > int64((time.Duration(1<<63-1))/time.Second) {
			fmt.Fprintln(os.Stderr, "Time limit is too large")
			return 4
		}
	}
	devices, err := listOpenCLDevices()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if *listDevices {
		for i, device := range devices {
			kind := "CPU/other"
			if device.GPU {
				kind = "GPU"
			}
			availability := ""
			if !device.Available {
				availability = " (unavailable or no kernel compiler)"
			}
			fmt.Printf("%d: %s — %s [%s]%s\n", i, device.Name, device.Vendor, kind, availability)
		}
		return 0
	}
	selected, err := selectOpenCLDevice(devices, *deviceIndex)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 4
	}
	templates, err := makeEventTemplates(id.UserID(*creator), *timestamp, json.RawMessage(*createContent))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 4
	}
	fmt.Fprintf(os.Stderr, "Using OpenCL device %d: %s (%s)\n", selected, devices[selected].Name, devices[selected].Vendor)
	if !devices[selected].GPU {
		fmt.Fprintln(os.Stderr, "Selected device is not a GPU; search will use its OpenCL implementation")
	}
	fmt.Fprintln(os.Stderr, "Compiling OpenCL kernel...")
	searcher, err := newOpenCLSearcher(selected, templates, *prefix, *profile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer searcher.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	duration := time.Duration(-1)
	if *maxSeconds >= 0 {
		duration = time.Duration(*maxSeconds) * time.Second
	}
	started := time.Now()
	nonce, checked, err := searchNonces(ctx, searcher, uint64(*indexStart)<<32, *batchLimit, duration, uint64(*logInterval), func(checked, next uint64, elapsed time.Duration) {
		fmt.Fprintf(os.Stderr, "Checked %d candidates in %s (%.2f M candidates/s), next nonce %012x\n", checked, elapsed.Round(time.Millisecond), float64(checked)/elapsed.Seconds()/1e6, next)
		if *profile {
			reportOpenCLProfile(searcher.stats, elapsed)
		}
	})
	elapsed := time.Since(started)
	if *profile && searcher.stats.Batches > 0 {
		reportOpenCLProfile(searcher.stats, elapsed)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s; checked %d candidates in %s\n", err, checked, elapsed.Round(time.Millisecond))
		if errors.Is(err, errTimeLimit) || errors.Is(err, errNonceExhausted) || errors.Is(err, context.Canceled) {
			return 1
		}
		return 2
	}
	event, eventID := templates.eventForNonce(nonce)
	if !strings.HasPrefix(eventID, *prefix) {
		fmt.Fprintln(os.Stderr, "OpenCL result failed CPU verification; refusing to emit an invalid room ID")
		return 2
	}
	roomID := id.RoomID("!" + eventID)
	fmt.Fprintf(os.Stderr, "Checked %d candidates in %s and found %s (nonce %012x)\n", checked, elapsed.Round(time.Millisecond), roomID, nonce)
	content := gjson.GetBytes(event, "content").Raw
	roomVersion := gjson.Get(content, "room_version").Str
	content, err = sjson.Delete(content, "room_version")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if _, err = fmt.Fprintln(os.Stdout, string(event)); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if err = json.NewEncoder(os.Stdout).Encode(map[string]any{
		"fi.mau.origin_server_ts": *timestamp, "fi.mau.room_id": roomID,
		"creation_content": json.RawMessage(content), "room_version": roomVersion,
	}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return 0
}

func reportOpenCLProfile(stats openCLStats, elapsed time.Duration) {
	fmt.Fprintf(os.Stderr, "OpenCL profile: last batch %d candidates, kernel %s; total kernel time %s / wall time %s (%.1f%%), %d dispatches\n",
		stats.LastBatch, stats.LastKernelTime.Round(time.Microsecond), stats.KernelTime.Round(time.Millisecond), elapsed.Round(time.Millisecond),
		100*stats.KernelTime.Seconds()/elapsed.Seconds(), stats.Batches)
}
