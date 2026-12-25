// Package rauth holds the pages and assets built into the program in cmd/rauth.
package rauth

import "embed"

//go:embed static/*
var Static embed.FS

//go:embed templates/*
var Templates embed.FS
