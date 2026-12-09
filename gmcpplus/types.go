package gmcpplus

// The compiled forms. Every one has "format": 1 and its "kind". A reader ignores members it
// does not know; encoding/json does.

// pos is the line of the element something was compiled from. Only Compile keeps it, to place
// its findings; it is not part of the compiled forms.
type pos struct{ line int }

// Format is the version of the compiled forms.
const Format = 1

// The kinds of compiled file.
const (
	KindGMCP      = "gmcp"
	KindLayout    = "layout"
	KindDefs      = "widget-defs"
	KindCatalogue = "widget-catalogue"
)

// GMCP is gmcp.json (section 3.3.3).
type GMCP struct {
	Format    int      `json:"format"`
	Kind      string   `json:"kind"`
	Look      *Look    `json:"look,omitempty"`
	Subscribe []string `json:"subscribe,omitempty"`
	// Listen are the GMCP messages the package listens for: names, or prefixes ending in ".*"
	// (section 3.3.3).
	Listen      []string `json:"listen,omitempty"`
	listenLines []int
	// ArtPacks are the shared art packs, alias to pack id (section 3.2.24).
	ArtPacks   map[string]string `json:"artPacks,omitempty"`
	packLines  map[string]int
	badPacks   []packDecl
	Widgets    string  `json:"widgets,omitempty"`
	WidgetDefs string  `json:"widgetDefs,omitempty"`
	Views      []View  `json:"views,omitempty"`
	Panels     []Panel `json:"panels,omitempty"`
	Routes     []Route `json:"routes,omitempty"`
}

type packDecl struct {
	alias string
	line  int
}

// Look names a skin's look.
type Look struct {
	ID    string `json:"id"`
	Title string `json:"title,omitempty"`
}

// View is a named unit with its alternatives.
type View struct {
	pos
	Name    string        `json:"name"`
	Reads   []string      `json:"reads,omitempty"`
	Layouts []Alternative `json:"layouts"`
}

// Alternative is one <layout> of a view.
type Alternative struct {
	File     string    `json:"file,omitempty"`
	Layout   *Layout   `json:"layout,omitempty"`
	Kind     string    `json:"kind,omitempty"`     // "layout" (default) or "widgets"
	Audience string    `json:"audience,omitempty"` // "all" (default) or "client"
	For      string    `json:"for,omitempty"`
	Requires *[]string `json:"requires,omitempty"`
}

// Needs is what an alternative requires.
func (a Alternative) Needs() []string {
	if a.Requires == nil {
		return nil
	}
	return *a.Requires
}

// Panel is one entry of the panel list (section 3.2.8).
type Panel struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Bind  string `json:"bind"`
}

// Route maps a place to a view (section 3.2.18).
type Route struct {
	pos
	Kind     string `json:"kind"`
	ID       string `json:"id,omitempty"`
	View     string `json:"view"`
	Region   string `json:"region,omitempty"`
	Priority int    `json:"priority,omitempty"`
}

// Layout is a compiled layout.
type Layout struct {
	pos
	artLine   int
	Format    int    `json:"format"`
	Kind      string `json:"kind"`
	ID        string `json:"id"`
	Version   string `json:"version"`
	Source    string `json:"source,omitempty"`
	SourceFnv string `json:"sourceFnv,omitempty"`
	// Art is the drawing when it is a file of the package, and ArtPack when it is of a shared
	// pack; the compiled member of both is "art". Drawing gives whichever there is.
	Art         string            `json:"-"`
	ArtPack     *ArtRef           `json:"-"`
	ArtFallback *ArtRef           `json:"artFallback,omitempty"`
	Tokens      map[string]string `json:"tokens,omitempty"`
	Palettes    *Palettes         `json:"palettes,omitempty"`
	Parts       []SVGPart         `json:"parts,omitempty"`
	Hits        []Hit             `json:"hits,omitempty"`
	Animate     []Animate         `json:"animate,omitempty"`
	Transitions []Transition      `json:"transitions,omitempty"`
	States      []StateDecl       `json:"states,omitempty"`
	ArtStates   []ArtState        `json:"artStates,omitempty"`
	Plays       []Play            `json:"plays,omitempty"`
	Screens     []Screen          `json:"screens"`
}

// Palettes are token sets chosen by a bound value.
type Palettes struct {
	By      *Binding                     `json:"by"`
	Default string                       `json:"default"`
	Sets    map[string]map[string]string `json:"sets"`
	Edge    []string                     `json:"edge,omitempty"`
}

// SVGPart recolours a layer of the art.
type SVGPart struct {
	pos
	Ref    string `json:"ref"`
	Fill   *Value `json:"fill,omitempty"`
	Stroke *Value `json:"stroke,omitempty"`
}

// Hit makes a layer of the art a control.
type Hit struct {
	pos
	Ref       string   `json:"ref"`
	Value     string   `json:"value,omitempty"`
	Key       string   `json:"key,omitempty"`
	HoverFill *Value   `json:"hoverFill,omitempty"`
	DownScale string   `json:"downScale,omitempty"`
	Name      string   `json:"name,omitempty"`
	On        []Action `json:"on,omitempty"`
}

// Condition is when="..." with when-in.
type Condition struct {
	When   *Value   `json:"when,omitempty"`
	WhenIn []string `json:"whenIn,omitempty"`
}

// Animate plays a standard effect.
type Animate struct {
	pos
	Ref    string `json:"ref"`
	Effect string `json:"effect"`
	Condition
	Period int    `json:"period,omitempty"`
	On     string `json:"on,omitempty"`
	For    int    `json:"for,omitempty"`
}

// Transition is a change of properties over time. To and From hold strings or numbers.
type Transition struct {
	pos
	Ref      string         `json:"ref"`
	ID       string         `json:"id,omitempty"`
	After    string         `json:"after,omitempty"`
	On       string         `json:"on,omitempty"`
	To       map[string]any `json:"to,omitempty"`
	From     map[string]any `json:"from,omitempty"`
	MS       *int           `json:"ms,omitempty"`
	Ease     string         `json:"ease,omitempty"`
	Delay    int            `json:"delay,omitempty"`
	Loop     int            `json:"loop,omitempty"`
	Yoyo     bool           `json:"yoyo,omitempty"`
	OnFinish string         `json:"onFinish,omitempty"`
}

// StateDecl holds properties while a state is on.
type StateDecl struct {
	pos
	Ref   string         `json:"ref"`
	On    string         `json:"on"`
	Set   map[string]any `json:"set"`
	MS    *int           `json:"ms,omitempty"`
	Ease  string         `json:"ease,omitempty"`
	Delay int            `json:"delay,omitempty"`
}

// ArtState keeps a state of the drawing set.
type ArtState struct {
	pos
	Name string `json:"name"`
	Condition
}

// Play runs an animation of the drawing.
type Play struct {
	pos
	Animation string `json:"animation"`
	Condition
}

// Screen is one screen of a layout.
type Screen struct {
	pos
	ID       string `json:"id"`
	Title    string `json:"title,omitempty"`
	Textport string `json:"textport,omitempty"` // "none" or absent
	Root     []Node `json:"root"`
}

// Node is a widget.
type Node struct {
	pos
	W        string           `json:"w"`
	ID       string           `json:"id,omitempty"`
	Anchor   string           `json:"anchor,omitempty"`
	Props    map[string]Value `json:"props,omitempty"`
	Columns  []Column         `json:"columns,omitempty"`
	On       []Action         `json:"on,omitempty"`
	Children []Node           `json:"children,omitempty"`
}

// Column is a table column.
type Column struct {
	Key   string `json:"key"`
	Title string `json:"title"`
}

// Action is an <on>. Args is JSON in which every value the XML rules read is a value object.
type Action struct {
	pos
	Event string `json:"event"`
	Cmd   string `json:"cmd,omitempty"`
	// Send is a command line sent as the player would type it (SPEC.3 3.2.6): a literal.
	Send  string `json:"send,omitempty"`
	Args  any    `json:"args,omitempty"`
	Set   string `json:"set,omitempty"`
	To    *Value `json:"to,omitempty"`
	Show  *Value `json:"show,omitempty"`
	Emit  string `json:"emit,omitempty"`
	Sound string `json:"sound,omitempty"`
}

// Defs is compiled widget definitions (section 3.2.21).
type Defs struct {
	Format int    `json:"format"`
	Kind   string `json:"kind"`
	Source string `json:"source,omitempty"`
	Defs   []Def  `json:"defs"`
}

// Def is one widget definition.
type Def struct {
	pos
	artLine  int
	ID       string `json:"id"`
	Fallback string `json:"fallback,omitempty"`
	// Art and ArtPack are as in Layout; Fallback above is the widget, ArtFallback the drawing.
	Art         string    `json:"-"`
	ArtPack     *ArtRef   `json:"-"`
	ArtFallback *ArtRef   `json:"artFallback,omitempty"`
	Props       []DefProp `json:"props,omitempty"`
	Parts       []Part    `json:"parts,omitempty"`
	Repeats     []Repeat  `json:"repeats,omitempty"`
	Hits        []Hit     `json:"hits,omitempty"`
}

// DefProp is a property of a definition.
type DefProp struct {
	Name    string `json:"name"`
	Default string `json:"default,omitempty"`
}

// Part sets attributes of a layer.
type Part struct {
	pos
	Ref   string           `json:"ref,omitempty"`
	Attrs map[string]Value `json:"attrs"`
	// Art is drawn inside the layer, in place of its own elements (<part art>).
	Art         *ArtRef `json:"art,omitempty"`
	ArtFallback *ArtRef `json:"artFallback,omitempty"`
}

// Repeat draws a layer once per row.
type Repeat struct {
	pos
	Ref   string   `json:"ref"`
	Rows  Value    `json:"rows"`
	StepX float64  `json:"stepX,omitempty"`
	StepY float64  `json:"stepY,omitempty"`
	Parts []Part   `json:"parts,omitempty"`
	On    []Action `json:"on,omitempty"`
}

// Catalogue is the compiled widget catalogue (section 3.2.15).
type Catalogue struct {
	Format  int             `json:"format"`
	Kind    string          `json:"kind"`
	Source  string          `json:"source,omitempty"`
	Widgets []CatalogWidget `json:"widgets"`
}

// CatalogWidget is one widget the player may choose.
type CatalogWidget struct {
	pos
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Group   string   `json:"group,omitempty"`
	Default bool     `json:"default,omitempty"`
	Places  []string `json:"places,omitempty"`
	Zone    string   `json:"zone,omitempty"`
	Styles  []Style  `json:"styles"`
}

// Style is one way of showing a widget.
type Style struct {
	pos
	ID       string   `json:"id"`
	Name     string   `json:"name,omitempty"`
	Requires []string `json:"requires,omitempty"`
	Root     []Node   `json:"root"`
}
