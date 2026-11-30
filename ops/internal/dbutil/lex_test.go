package dbutil

import (
	"reflect"
	"testing"
)

func TestTokensSkipsLiteralsQuotesAndComments(t *testing.T) {
	sql := "SELECT 'delete', \"update\", `insert`, [drop] FROM t -- truncate\n WHERE x = $$alter$$ AND y = $tag$create$tag$ /* grant */"
	want := []string{"select", "from", "t", "where", "x", "and", "y"}
	if got := Tokens(sql); !reflect.DeepEqual(got, want) {
		t.Fatalf("Tokens = %v, want %v", got, want)
	}
}

func TestTokensKeepsDoubleQuotedEscapesInside(t *testing.T) {
	sql := "select 'it''s delete', \"a\"\"b update\" from t"
	want := []string{"select", "from", "t"}
	if got := Tokens(sql); !reflect.DeepEqual(got, want) {
		t.Fatalf("Tokens = %v, want %v", got, want)
	}
}

func TestSingleStatement(t *testing.T) {
	for sql, want := range map[string]bool{
		"":                        true,
		"select 1":                true,
		"select 1;":               true,
		"select ';'":              true,
		"select 1; drop table t":  false,
		"select 1;;":              false,
		"select 1 -- ;\n from t":  true,
		"select 1 /* ; */ from t": true,
	} {
		if got := SingleStatement(sql); got != want {
			t.Fatalf("SingleStatement(%q) = %v, want %v", sql, got, want)
		}
	}
}

func TestContainsPhrase(t *testing.T) {
	words := []string{"select", "for", "update", "from", "t"}
	if !ContainsPhrase(words, "for", "update") {
		t.Fatal("没有找到短语")
	}
	if ContainsPhrase(words, "update", "for") {
		t.Fatal("找到了不存在的短语")
	}
	if !ContainsWord(words, "from") || ContainsWord(words, "delete") {
		t.Fatal("ContainsWord 不对")
	}
}

func TestHasSemicolonOnlyOutsideQuotes(t *testing.T) {
	if HasSemicolon("select ';' from t") {
		t.Fatal("字符串里的分号被当成语句分隔")
	}
	if !HasSemicolon("select 1; select 2") {
		t.Fatal("语句分隔没有被发现")
	}
}
