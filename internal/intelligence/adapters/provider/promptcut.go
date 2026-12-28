package provider

// Detecting a cut prompt (AI-CTX-2). Ollama does not refuse a prompt longer than the model's
// context: it drops the front of it and answers from the rest, and nothing in the reply says so.
// Ollama then keeps about HALF the context, so the reported prompt size falls to half of the
// real one or less. That gap is what this looks for: the reported count against an estimate
// made from the text itself.
//
// It is an estimate, not a tokenizer. A server that cuts to exactly its context size, with a
// prompt only slightly over it, would not be noticed.

const (
	// minEstimateToJudge: below this the chat template around the prompt weighs too much.
	minEstimateToJudge = 300
	// cutFraction: a model that read less than this share of the estimate did not read it all.
	// A whole prompt measures about 1, a cut one 0.6 or less (TestPromptWasCut).
	cutFraction = 0.7
)

// promptWasCut reports whether the server read clearly less than the prompt it was sent.
// readTokens 0 means the server did not report a count, so nothing can be said.
func promptWasCut(prompt string, readTokens int) bool {
	est := estimateTokens(prompt)
	if readTokens <= 0 || est < minEstimateToJudge {
		return false
	}
	return float64(readTokens) < cutFraction*float64(est)
}

// estimateTokens approximates how many tokens a model's tokenizer makes of s. It aims low, so
// that a tokenizer that makes more (one token per digit, say) never looks like a cut.
// Letters go ten to a token at most, digits three, punctuation two; one blank before a
// word is part of that word.
func estimateTokens(s string) int {
	const (
		none = iota
		letter
		digit
		punct
	)
	per := map[int]int{letter: 10, digit: 3, punct: 2}
	total, kind, run := 0, none, 0
	flush := func() {
		if run > 0 {
			total += (run + per[kind] - 1) / per[kind]
		}
		run = 0
	}
	for _, r := range s {
		k := punct
		switch {
		case r == ' ' || r == '\t' || r == '\r':
			k = none
		case r == '\n':
			flush()
			kind = none
			total++
			continue
		case r >= '0' && r <= '9':
			k = digit
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r > 0x7f:
			k = letter
		}
		if k != kind {
			flush()
			kind = k
		}
		if k != none {
			run++
		}
	}
	flush()
	return total
}
