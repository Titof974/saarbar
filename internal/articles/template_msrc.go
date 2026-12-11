package articles

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// maxProducts bounds the products a record names that an extraction keeps: a flaw in
// Windows is in every release of it, for every architecture.
const maxProducts = 30

// msrcVulnerability is what a template reads of a vulnerability in Microsoft's update guide.
type msrcVulnerability struct {
	Value []struct {
		CVE         string `json:"cveNumber"`
		Title       string `json:"cveTitle"`
		Description string `json:"description"`
		Severity    string `json:"severity"`
		Impact      string `json:"impact"`
		Exploited   string `json:"exploited"`
		BaseScore   string `json:"baseScore"`
		Tag         string `json:"tag"`
		IssuingCNA  string `json:"issuingCna"`
	} `json:"value"`
}

// msrcProducts is what a template reads of the products a vulnerability affects.
type msrcProducts struct {
	Value []struct {
		Product string `json:"product"`
	} `json:"value"`
}

// readMSRC reads a vulnerability of Microsoft's update guide from its API.  The guide's own
// pages are built by a script, and give a plain request no text.
func readMSRC(ctx context.Context, r records, item Item) (store.Extraction, error) {
	id := firstMatch(cveNamed, item.GUID, item.Title, item.URL)
	if id == "" {
		return store.Extraction{}, errNoRecord
	}
	filter := url.Values{"$filter": {"cveNumber eq '" + id + "'"}}.Encode()
	base := at(r.MSRC, msrcAddress) + "/sug/v2.0/en-US/"
	body, err := r.get(ctx, base+"vulnerability?"+filter)
	if err != nil {
		return store.Extraction{}, fmt.Errorf("reading %s from Microsoft's update guide: %w", id, err)
	}
	var vuln msrcVulnerability
	if err := json.Unmarshal(body, &vuln); err != nil {
		return store.Extraction{}, fmt.Errorf("reading %s from Microsoft's update guide: %w", id, err)
	}
	if len(vuln.Value) == 0 {
		return store.Extraction{}, fmt.Errorf("Microsoft's update guide has no %s yet", id)
	}
	v := vuln.Value[0]
	e := store.Extraction{Vulnerability: true, IDs: []string{cmp.Or(v.CVE, id)}, Affects: store.AffectsProduct,
		Vendor: "Microsoft", Exploited: strings.EqualFold(v.Exploited, "yes"),
		Summary:  cmp.Or(summaryOf(v.Description), v.Title),
		Severity: severityOf(v.Severity)}
	if e.Severity == store.SeverityUnknown {
		e.Severity = severityOfScore(scoreOf(v.BaseScore))
	}
	// A flaw another CNA issued, Chrome's in Edge, is that vendor's.
	if v.IssuingCNA != "" && !strings.EqualFold(v.IssuingCNA, "Microsoft") {
		e.Vendor = v.IssuingCNA
	}
	body, err = r.get(ctx, base+"affectedProduct?"+filter)
	if err != nil {
		return store.Extraction{}, fmt.Errorf("reading the products %s affects: %w", id, err)
	}
	var products msrcProducts
	if err := json.Unmarshal(body, &products); err != nil {
		return store.Extraction{}, fmt.Errorf("reading the products %s affects: %w", id, err)
	}
	for _, p := range products.Value {
		if len(e.Products) == maxProducts {
			break
		}
		e.Products = addUnique(e.Products, p.Product)
	}
	if len(e.Products) == 0 {
		e.Products = addUnique(e.Products, v.Tag)
	}
	return e, nil
}
