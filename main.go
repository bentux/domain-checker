// Domain checker tells whether a domain name looks legitimate. See docs/CODE.md.
package main

import (
	"context"
	"embed"
	"io/fs"
	"log"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

//go:embed frontend
var frontend embed.FS

// App holds the functions exposed to the interface.
type App struct {
	ctx     context.Context
	checker *Checker
}

// Check is called by app.js as window.go.main.App.Check.
func (a *App) Check(input string) Report { return a.checker.Check(a.ctx, input) }

// Follow and Subdomains contact extra services: the interface only calls them on request.
func (a *App) Follow(input string) Trail { return a.checker.Follow(a.ctx, input) }

func (a *App) Subdomains(input string) SubdomainReport { return a.checker.Subdomains(a.ctx, input) }

func (a *App) LoadKeys() (Keys, error) { return loadKeys() }

// SaveKeys returns an empty text if the keys are saved, otherwise the reason.
func (a *App) SaveKeys(k Keys) Text { return textOf(saveKeys(k)) }

func main() {
	assets, err := fs.Sub(frontend, "frontend")
	if err != nil {
		log.Fatal(err)
	}
	app := &App{ctx: context.Background(), checker: newChecker()}
	err = wails.Run(&options.App{
		Title:            "Domain checker",
		Width:            1000,
		Height:           780,
		MinWidth:         480,
		MinHeight:        520,
		BackgroundColour: options.NewRGB(238, 241, 246),
		AssetServer:      &assetserver.Options{Assets: assets},
		OnStartup:        func(ctx context.Context) { app.ctx = ctx },
		Bind:             []any{app},
	})
	if err != nil {
		log.Fatal(err)
	}
}
