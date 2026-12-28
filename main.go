// Domain checker vérifie si un nom de domaine semble légitime. Voir docs/CODE.md.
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

// App expose une seule fonction à l'interface.
type App struct {
	ctx     context.Context
	checker *Checker
}

// Check est appelée par app.js sous le nom window.go.main.App.Check.
func (a *App) Check(input string) Report { return a.checker.Check(a.ctx, input) }

// Follow et Subdomains contactent des services de plus : l'interface ne les appelle qu'à la demande.
func (a *App) Follow(input string) Trail { return a.checker.Follow(a.ctx, input) }

func (a *App) Subdomains(input string) SubdomainReport { return a.checker.Subdomains(a.ctx, input) }

func (a *App) LoadKeys() (Keys, error) { return loadKeys() }

// SaveKeys rend un texte vide si les clés sont enregistrées, sinon le motif.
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
