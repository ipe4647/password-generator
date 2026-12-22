package passgen

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

var testValues Values
var pg *PasswordGenerator

func TestMain(m *testing.M) {
	testValues, _ = loadValues()
	// wordlist path is one level up
	testValues.WORDLIST_PATH = "../" + testValues.WORDLIST_PATH
	pg, _ = NewPasswordGenerator(testValues)
	os.Exit(m.Run())
}

func loadValues() (Values, error) {
	var values Values

	yamlFile, err := os.ReadFile("../values/values.yaml")
	if err != nil {
		return values, err
	}

	err = yaml.Unmarshal(yamlFile, &values)
	if err != nil {
		return values, err
	}

	return values, nil
}

func TestApplyModifications(t *testing.T) {
	pwd := []rune("password")
	originalPwd := string(pwd)
	modifiedIndexes := []int{1, 3}
	result := pg.applyModifications(pwd, modifiedIndexes)

	if len(pwd) != len(result) {
		t.Errorf("Expected length: %d, Got: %d", len(originalPwd), len(result))
	}

	if reflect.DeepEqual(originalPwd, result) {
		t.Errorf("Random Number not added")
	}
}

func TestMapSymbols(t *testing.T) {
	var input, expected []rune
	for k, v := range testValues.SYMBOL_MAPPING {
		input = append(input, []rune(k)...)
		expected = append(expected, []rune(v)...)
	}

	result := pg.mapSymbols(input)

	if string(result) != string(expected) {
		t.Errorf("Expected: %s, Got: %s", string(expected), string(result))
	}
}

func TestAddRandomSymbols(t *testing.T) {
	pwd := []rune("password")
	originalPwd := string(pwd)

	modifiedIndexes := []int{1, 3}
	modifiedPwd, modifiedIndexes := pg.addRandomSymbols(pwd, modifiedIndexes)

	if len(modifiedIndexes) < 3 || len(modifiedIndexes) > 4 {
		t.Errorf("Expected 3/4 modified indexes, Got: %d", len(modifiedIndexes))
	}

	if reflect.DeepEqual(originalPwd, modifiedPwd) {
		t.Errorf("Symbols not added")
	}
}

func TestAddRandomUppercase(t *testing.T) {
	pwd := []rune("password")
	originalPwd := string(pwd)
	modifiedIndexes := []int{1, 3}
	modifiedPwd, modifiedIndexes := pg.addRandomUppercase(pwd, modifiedIndexes)

	if len(modifiedIndexes) < 3 || len(modifiedIndexes) > 4 {
		t.Errorf("Expected 3/4 modified indexes, Got: %d", len(modifiedIndexes))
	}

	if reflect.DeepEqual(originalPwd, modifiedPwd) {
		t.Errorf("Uppercase not added")
	}
}

func TestLoadWordsFromURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("11111\talpha\n11112\tbeta\ngamma"))
	}))
	defer srv.Close()

	words, err := loadWordsFromURL(srv.URL)
	if err != nil {
		t.Fatalf("Error loading words from URL: %v", err)
	}
	if !reflect.DeepEqual(words, []string{"alpha", "beta", "gamma"}) {
		t.Errorf("Unexpected words: %v", words)
	}
}

func TestLoadWordsFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "words.txt")
	if err := os.WriteFile(path, []byte("11111\tone\n11112\ttwo"), 0o600); err != nil {
		t.Fatal(err)
	}
	words, err := loadWordsFromFile(path)
	if err != nil || !reflect.DeepEqual(words, []string{"one", "two"}) {
		t.Errorf("Got %v, %v", words, err)
	}
	if _, err := loadWordsFromFile(filepath.Join(t.TempDir(), "missing.txt")); err == nil {
		t.Error("Expected error for missing file")
	}
}

func TestBundledWordList(t *testing.T) {
	words, err := loadWordsFromFile("../wordlists/wordlist.txt")
	if err != nil {
		t.Fatal(err)
	}
	if len(words) != 7776 {
		t.Errorf("Expected 7776 bundled words, got %d", len(words))
	}
	if words[0] != "abacus" {
		t.Errorf("Unexpected first bundled word: %q", words[0])
	}
}

func TestGetSymbol(t *testing.T) {
	if _, err := getSymbol(""); err == nil {
		t.Error("Expected error for empty symbols")
	}
	if s, _ := getSymbol("-"); s != "-" {
		t.Errorf("Expected -, got %s", s)
	}
	for i := 0; i < 50; i++ {
		s, err := getSymbol("-_.")
		if err != nil || !strings.Contains("-_.", s) {
			t.Fatalf("Unexpected symbol %q, %v", s, err)
		}
	}
}

func TestContains(t *testing.T) {
	if !contains([]int{1, 2}, 2) || contains([]int{1, 2}, 3) || contains(nil, 0) {
		t.Error("contains returned wrong result")
	}
}

func TestGenerator(t *testing.T) {
	plain, symbol := pg.generator()
	words := strings.Split(plain, " ")
	if len(words) != 3 {
		t.Fatalf("Expected 3 words, got %q", plain)
	}
	if n := len(strings.Join(words, "")); n < testValues.MIN_PASSWORD_LENGTH || n > testValues.MAX_PASSWORD_LENGTH-2 {
		t.Errorf("Word length %d out of range", n)
	}
	if len(symbol) != len(plain) {
		t.Errorf("Expected symbol password length %d, got %d", len(plain), len(symbol))
	}
}

func TestGeneratePasswords(t *testing.T) {
	for _, n := range []int{1, testValues.PASSWORD_PER_ROUTINE, testValues.PASSWORD_PER_ROUTINE*2 + 1} {
		pwds, err := pg.GeneratePasswords(n)
		if err != nil {
			t.Fatal(err)
		}
		if len(pwds) != n {
			t.Fatalf("Expected %d passwords, got %d", n, len(pwds))
		}
		for _, p := range pwds {
			if p.Xkcd == "" || p.Original == "" || p.Length != len(p.Xkcd) {
				t.Errorf("Invalid password %+v", p)
			}
		}
	}
}

func TestAddRandomNumber(t *testing.T) {
	pwd := []rune("password")
	originalPwd := string(pwd)
	modifiedIndexes := []int{1, 3}
	modifiedPwd, modifiedIndexes := pg.addRandomNumber(pwd, modifiedIndexes)

	if len(modifiedIndexes) < 3 || len(modifiedIndexes) > 4 {
		t.Errorf("Expected 3/4 modified indexes, Got: %d", len(modifiedIndexes))
	}

	if reflect.DeepEqual(originalPwd, modifiedPwd) {
		t.Errorf("Random Number not added")
	}
}
