package outbound

// Template describes a supported outbound / multi-region integration.
type Template struct {
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	Repo        string `json:"repo"`
	Description string `json:"description"`
}

// Templates returns the supported outbound / multi-region engines.
func Templates() []Template {
	return []Template{
		{
			Kind:        "psiroute",
			Name:        "PsiRoute",
			Repo:        "https://github.com/icubaby/PsiRoute",
			Description: "Multi-region routing using Psiphon tunnels on the foreign node.",
		},
		{
			Kind:        "regionhop",
			Name:        "regionhop",
			Repo:        "https://github.com/freeb5d/regionhop",
			Description: "Automatic region hopping for clean outbound exits.",
		},
		{
			Kind:        "vps-psiphon",
			Name:        "vps-psiphon",
			Repo:        "https://github.com/Chara-Freedom/vps-psiphon",
			Description: "Psiphon outbound proxy helper for foreign VPS nodes.",
		},
		{
			Kind:        "xpsiphon",
			Name:        "xPsiphon",
			Repo:        "https://github.com/IzumiRain/xPsiphon",
			Description: "Psiphon-based multi-region outbound integration.",
		},
		{
			Kind:        "direct",
			Name:        "Direct",
			Repo:        "",
			Description: "Route traffic directly out of the foreign server.",
		},
	}
}
