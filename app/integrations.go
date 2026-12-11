package app

// integrationsCore materializes every integration plug-in that has
// self-registered via memql.RegisterPlugin: the engine's own, blank-imported
// in app/plugins_core.go, and those of every MemQL app the program imports.
func (a *App) integrationsCore() {
	a.materializePlugins()
	a.Logger.Info("core integration providers registered")
}
