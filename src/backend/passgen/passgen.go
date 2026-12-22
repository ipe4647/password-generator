package passgen

import (
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"math/rand"
	"net/http"
	"os"
	"strings"
	"sync"
)

type PasswordGenerator struct {
	wordlist []string
	values   Values
}

type Password struct {
	Xkcd     string
	Original string
	Length   int
}

type Values struct {
	MIN_PASSWORD_LENGTH  int               `yaml:"MIN_PASSWORD_LENGTH"`
	MAX_PASSWORD_LENGTH  int               `yaml:"MAX_PASSWORD_LENGTH"`
	BETWEEN_SYMBOLS      string            `yaml:"BETWEEN_SYMBOLS"`
	INSIDE_SYMBOLS       string            `yaml:"INSIDE_SYMBOLS"`
	PASSWORD_PER_ROUTINE int               `yaml:"PASSWORD_PER_ROUTINE"`
	SYMBOL_MAPPING       map[string]string `yaml:"SYMBOL_MAPPING"`
	WORDLIST_PATH        string            `yaml:"WORDLIST_PATH"`
}

var (
	once     sync.Once
	wordList []string
)

// NewPasswordGenerator creates a new PasswordGenerator instance.
func NewPasswordGenerator(values Values) (*PasswordGenerator, error) {
	var err error
	once.Do(func() {
		if strings.HasPrefix(values.WORDLIST_PATH, "http://") || strings.HasPrefix(values.WORDLIST_PATH, "https://") {
			wordList, err = loadWordsFromURL(values.WORDLIST_PATH)
		} else {
			wordList, err = loadWordsFromFile(values.WORDLIST_PATH)
		}
		if err != nil {
			log.Fatalf("Error loading wordlist: %v", err)
		}
	})
	generator := &PasswordGenerator{
		wordlist: wordList,
		values:   values,
	}

	return generator, nil
}

func loadWordsFromURL(url string) ([]string, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("unexpected HTTP status %s", resp.Status)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	words := parseWordList(string(data))
	if len(words) == 0 {
		return nil, errors.New("wordlist contains no words")
	}
	log.Default().Printf("Loaded %d words from URL\n", len(words))
	return words, nil
}

func loadWordsFromFile(filename string) ([]string, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		log.Printf("File %s not found.\n", filename)
		return nil, err
	}
	words := parseWordList(string(data))
	if len(words) == 0 {
		return nil, errors.New("wordlist contains no words")
	}
	return words, nil
}

func parseWordList(contents string) []string {
	words := make([]string, 0)
	for _, line := range strings.Split(contents, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}

		word := fields[0]
		if len(fields) >= 2 && isDiceKey(fields[0]) {
			word = fields[1]
		}
		if word != "" {
			words = append(words, word)
		}
	}
	return words
}

func isDiceKey(value string) bool {
	if len(value) != 5 {
		return false
	}
	for _, char := range value {
		if char < '1' || char > '6' {
			return false
		}
	}
	return true
}

func getSymbol(symbols string) (string, error) {
	// Handle the case where symbols is empty.
	if symbols == "" {
		return "", errors.New("symbol list is empty")
	}
	// Handle the case where symbols has only one char.
	if len(symbols) == 1 {
		return symbols, nil
	}
	symbolIndex := rand.Intn(len(symbols))
	symbol := string(symbols[symbolIndex])

	return symbol, nil
}

func (pg *PasswordGenerator) generator() (string, string) {
	var symbol string
	passwordWords := make([]string, 3)
	totalLength := 0
	for totalLength < pg.values.MIN_PASSWORD_LENGTH || totalLength > pg.values.MAX_PASSWORD_LENGTH-2 {
		totalLength = 0
		for i := 0; i < 3; i++ {
			randomIndex, _ := cryptorand.Int(cryptorand.Reader, big.NewInt(int64((len(pg.wordlist)))))
			passwordWords[i] = pg.wordlist[randomIndex.Int64()]
			totalLength += len(passwordWords[i])
		}
	}
	plainPassword := strings.Join(passwordWords, " ")
	symbol, err := getSymbol(pg.values.BETWEEN_SYMBOLS)
	if err != nil {
		symbol = ""
	}
	symbolPassword := strings.Join(passwordWords, symbol)
	return plainPassword, symbolPassword
}

func (pg *PasswordGenerator) mapSymbols(input []rune) []rune {
	for i, char := range input {
		if replacement, ok := pg.values.SYMBOL_MAPPING[string(char)]; ok {
			input[i] = []rune(replacement)[0]
		}
	}
	return input
}

func (pg *PasswordGenerator) addRandomSymbols(pwd []rune, modifiedIndexes []int) ([]rune, []int) {
	count := rand.Intn(2) + 1
	for i := 0; i < count; {
		index := rand.Intn(len(pwd)-2) + 1

		if !contains(modifiedIndexes, index) {
			symbol, err := getSymbol(pg.values.INSIDE_SYMBOLS)
			if err != nil {
				log.Fatalf("INSIDE_SYMBOLS is empty")
			}
			pwd[index] = []rune(string(symbol))[0]
			modifiedIndexes = append(modifiedIndexes, index)
			i++
		}
	}
	return pwd, modifiedIndexes
}

func (pg *PasswordGenerator) addRandomUppercase(pwd []rune, modifiedIndexes []int) ([]rune, []int) {
	count := rand.Intn(2) + 1
	for i := 0; i < count; {
		index := rand.Intn(len(pwd))

		if !contains(modifiedIndexes, index) {
			pwd[index] = []rune(strings.ToUpper(string(pwd[index])))[0]
			modifiedIndexes = append(modifiedIndexes, index)
			i++
		}
	}
	return pwd, modifiedIndexes
}

func (pg *PasswordGenerator) addRandomNumber(pwd []rune, modifiedIndexes []int) ([]rune, []int) {
	count := rand.Intn(2) + 1
	for i := 0; i < count; {
		index := rand.Intn(len(pwd))

		if !contains(modifiedIndexes, index) {
			pwd[index] = '0' + rune(rand.Intn(10))
			modifiedIndexes = append(modifiedIndexes, index)
			i++
		}
	}
	return pwd, modifiedIndexes
}

func (pg *PasswordGenerator) applyModifications(password []rune, modifiedIndexes []int) []rune {
	order := rand.Perm(3)
	for _, idx := range order {
		switch idx {
		case 0:
			password, modifiedIndexes = pg.addRandomUppercase(password, modifiedIndexes)
		case 1:
			password, modifiedIndexes = pg.addRandomSymbols(password, modifiedIndexes)
		case 2:
			password, modifiedIndexes = pg.addRandomNumber(password, modifiedIndexes)
		}
	}
	return password
}

func contains(slice []int, val int) bool {
	for _, item := range slice {
		if item == val {
			return true
		}
	}
	return false
}

func (pg *PasswordGenerator) GeneratePasswords(numPasswords int) ([]Password, error) {
	var wg sync.WaitGroup
	passwords := make([]Password, numPasswords)
	resultChan := make(chan Password, numPasswords)

	numGoroutines := (numPasswords + pg.values.PASSWORD_PER_ROUTINE - 1) / pg.values.PASSWORD_PER_ROUTINE

	for g := 0; g < numGoroutines; g++ {
		wg.Add(1)
		modifiedIndexes := make([]int, 0)

		numToGenerate := pg.values.PASSWORD_PER_ROUTINE
		if g == numGoroutines-1 {
			numToGenerate = numPasswords - (g * pg.values.PASSWORD_PER_ROUTINE)
		}
		go func(numToGenerate int, modifiedIndexes []int) {
			defer wg.Done()

			for i := 0; i < numToGenerate; i++ {
				original, modified := pg.generator()
				modifiedRune := []rune(modified)
				xkcd := pg.applyModifications(modifiedRune, modifiedIndexes)
				xkcd = pg.mapSymbols(xkcd)
				length := len(xkcd)
				resultChan <- Password{Xkcd: string(xkcd), Original: original, Length: length}
			}
		}(numToGenerate, modifiedIndexes)
	}

	go func() {
		wg.Wait()
		close(resultChan)
	}()

	i := 0
	for result := range resultChan {
		passwords[i] = result
		i++
	}

	return passwords, nil
}
