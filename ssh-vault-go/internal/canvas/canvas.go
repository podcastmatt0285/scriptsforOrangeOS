// Package canvas is a fixed-size character grid that the TUI draws on with
// absolute positions, the same way the bash version used tput cup. It keeps
// the exact geometry of the bash screens and renders to ANSI text.
package canvas

import (
	"strings"
	"unicode/utf8"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/theme"
)

type cell struct {
	r     rune
	style string
}

// Canvas is a Rows x Cols grid of styled runes.
type Canvas struct {
	Rows, Cols int
	cells      [][]cell
}

// New makes a blank canvas.
func New(rows, cols int) *Canvas {
	c := &Canvas{Rows: rows, Cols: cols}
	c.cells = make([][]cell, rows)
	for i := range c.cells {
		c.cells[i] = make([]cell, cols)
		for j := range c.cells[i] {
			c.cells[i][j] = cell{r: ' '}
		}
	}
	return c
}

// Put writes text starting at (row, col) in one style, clipped at the edge.
// Every rune takes one column, as in the bash version.
func (c *Canvas) Put(row, col int, style, text string) int {
	if row < 0 || row >= c.Rows {
		return col + utf8.RuneCountInString(text)
	}
	for _, r := range text {
		if r == '\n' || r == '\r' {
			continue
		}
		if r == '\t' {
			r = ' '
		}
		if col >= 0 && col < c.Cols {
			c.cells[row][col] = cell{r: r, style: style}
		}
		col++
	}
	return col
}

// Fill paints a run of spaces in a style (used for hero bars and selections).
func (c *Canvas) Fill(row, col, width int, style string) {
	c.Put(row, col, style, strings.Repeat(" ", max(0, width)))
}

// Segments writes several differently styled pieces one after another.
type Seg struct {
	Style, Text string
}

// PutSegs writes segments left to right and returns the next column.
func (c *Canvas) PutSegs(row, col int, segs ...Seg) int {
	for _, s := range segs {
		col = c.Put(row, col, s.Style, s.Text)
	}
	return col
}

// Box draws a rounded box like the bash draw_box: ╭─ TITLE ─╮ with the title
// in the accent colour.
func (c *Canvas) Box(top, left, width, height int, title, border, accent string) {
	inner := width - 2
	if inner < 6 {
		return
	}
	maxTitle := inner - 4
	tr := []rune(title)
	if len(tr) > maxTitle && maxTitle > 3 {
		title = string(tr[:maxTitle-3]) + "..."
	} else if len(tr) > maxTitle {
		title = string(tr[:max(0, maxTitle)])
	}
	dashRem := inner - utf8.RuneCountInString(title) - 4
	if dashRem < 0 {
		dashRem = 0
	}
	col := c.Put(top, left, border, "╭─ ")
	col = c.Put(top, col, accent, title)
	col = c.Put(top, col, border, " "+strings.Repeat("─", dashRem)+"╮")
	for r := 1; r < height-1; r++ {
		c.Put(top+r, left, border, "│")
		c.Put(top+r, left+1, "", strings.Repeat(" ", inner))
		c.Put(top+r, left+inner+1, border, "│")
	}
	c.Put(top+height-1, left, border, "╰"+strings.Repeat("─", inner)+"╯")
}

// Fit pads or clips text to exactly width runes, adding "..." when clipped,
// like the bash fit_text.
func Fit(text string, width int) string {
	if width <= 0 {
		return ""
	}
	r := []rune(text)
	if len(r) > width {
		if width > 3 {
			r = append(r[:width-3], []rune("...")...)
		} else {
			r = r[:width]
		}
	}
	s := string(r)
	if n := len(r); n < width {
		s += strings.Repeat(" ", width-n)
	}
	return s
}

// Clip shortens text to at most width runes without padding.
func Clip(text string, width int) string {
	r := []rune(text)
	if len(r) <= width {
		return text
	}
	if width > 3 {
		return string(r[:width-3]) + "..."
	}
	if width <= 0 {
		return ""
	}
	return string(r[:width])
}

// Render turns the canvas into ANSI text, one line per row.
func (c *Canvas) Render() string {
	var b strings.Builder
	for i, row := range c.cells {
		cur := ""
		for _, ce := range row {
			if ce.style != cur {
				b.WriteString(theme.Reset)
				b.WriteString(ce.style)
				cur = ce.style
			}
			b.WriteRune(ce.r)
		}
		b.WriteString(theme.Reset)
		if i < len(c.cells)-1 {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// Plain renders the canvas without colours, trimming trailing spaces. Used by
// screen snapshot tests.
func (c *Canvas) Plain() string {
	var b strings.Builder
	for i, row := range c.cells {
		var line strings.Builder
		for _, ce := range row {
			line.WriteRune(ce.r)
		}
		b.WriteString(strings.TrimRight(line.String(), " "))
		if i < len(c.cells)-1 {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// RenderCrop renders the top-left rows x cols of the canvas (the part a
// terminal smaller than the minimum layout can show). Zero means no limit.
func (c *Canvas) RenderCrop(rows, cols int) string {
	if rows <= 0 || rows > c.Rows {
		rows = c.Rows
	}
	if cols <= 0 || cols > c.Cols {
		cols = c.Cols
	}
	var b strings.Builder
	for i := 0; i < rows; i++ {
		cur := ""
		for _, ce := range c.cells[i][:cols] {
			if ce.style != cur {
				b.WriteString(theme.Reset)
				b.WriteString(ce.style)
				cur = ce.style
			}
			b.WriteRune(ce.r)
		}
		b.WriteString(theme.Reset)
		if i < rows-1 {
			b.WriteByte('\n')
		}
	}
	return b.String()
}
