package common

import (
	"context"
	"testing"
)

func TestNotifyWriteTellsTheInnerObserverThenItsCallers(t *testing.T) {
	var got []string
	outer := ContextWithWriteObserver(context.Background(), func(concept, id string) {
		got = append(got, "outer "+concept+" "+id)
	})
	inner := ContextWithWriteObserver(outer, func(concept, id string) {
		got = append(got, "inner "+concept+" "+id)
	})

	NotifyWrite(inner, "v1:catalog:item", "o1")

	want := []string{"inner v1:catalog:item o1", "outer v1:catalog:item o1"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("observers told %v, want %v", got, want)
	}
}

func TestContextWithoutWriteObserverMasksEveryObserver(t *testing.T) {
	told := false
	ctx := ContextWithWriteObserver(context.Background(), func(string, string) { told = true })

	NotifyWrite(ContextWithoutWriteObserver(ctx), "v1:catalog:item", "o1")
	NotifyWrite(context.Background(), "v1:catalog:item", "o2")

	if told {
		t.Fatal("a masked context still told the observer")
	}
}
