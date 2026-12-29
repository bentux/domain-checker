package main

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Text holds the same sentence in both languages: the interface picks one, and can switch without a new check.
// It is also an error, for messages meant for the user.
type Text struct {
	FR string `json:"fr"`
	EN string `json:"en"`
}

func (t Text) Error() string { return t.EN }

func (t Text) plus(o Text) Text { return Text{t.FR + o.FR, t.EN + o.EN} }

// same is for proper names, identical in both languages.
func same(s string) Text { return Text{s, s} }

// tr fills two sentences with the same values. A value of type Text is taken in the language of the sentence.
func tr(fr, en string, args ...any) Text {
	fill := func(format string, pick func(Text) string) string {
		vals := make([]any, len(args))
		for i, a := range args {
			vals[i] = a
			if t, ok := a.(Text); ok {
				vals[i] = pick(t)
			}
		}
		return fmt.Sprintf(format, vals...)
	}
	return Text{fill(fr, func(t Text) string { return t.FR }), fill(en, func(t Text) string { return t.EN })}
}

// textOf returns the message of an error, or an empty text if there is none.
func textOf(err error) Text {
	if err == nil {
		return Text{}
	}
	if t, ok := errors.AsType[Text](err); ok {
		return t
	}
	return same(err.Error())
}

// join writes "a, b and c".
func join(s []string) Text {
	if len(s) < 2 {
		return same(strings.Join(s, ""))
	}
	return tr("%s et %s", "%s and %s", strings.Join(s[:len(s)-1], ", "), s[len(s)-1])
}

var months = [...]string{"janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre"}

func date(t time.Time) Text {
	d := fmt.Sprint(t.Day())
	if t.Day() == 1 {
		d = "1er"
	}
	return Text{fmt.Sprintf("%s %s %d", d, months[t.Month()-1], t.Year()), t.Format("2 January 2006")}
}

func years(d time.Duration) Text {
	n := int(d / (365*day + 6*time.Hour))
	if n <= 1 {
		return tr("un an", "a year")
	}
	return tr("%d ans", "%d years", n)
}
