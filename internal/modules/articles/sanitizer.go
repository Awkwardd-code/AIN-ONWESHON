package articles

import "github.com/microcosm-cc/bluemonday"

var publicHTMLPolicy = bluemonday.UGCPolicy()

func sanitizeHTML(input string) string {
	return publicHTMLPolicy.Sanitize(input)
}
