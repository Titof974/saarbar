package notify

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

const (
	space = "AAAA-bb_C1"
	key   = "test-key-not-a-real-chat-key"
	// What Chat puts in the URL; the canonical form encodes the = the same way.
	token     = "Xy9z_Ab-cD0eF1gH2iJ3kL4mN5oP6qR7sT8uV9wX0yZ%3D"
	canonical = "https://chat.googleapis.com/v1/spaces/" + space + "/messages?key=" + key + "&token=" + token
)

func TestParseChatWebhookAccepts(t *testing.T) {
	for _, c := range []struct{ name, raw string }{
		{"as Chat gives it", canonical},
		{"padded with blanks", " \t" + canonical + " \n"},
		{"uppercase scheme and host",
			"HTTPS://Chat.GoogleApis.COM/v1/spaces/" + space + "/messages?key=" + key + "&token=" + token},
		{"token before key",
			"https://chat.googleapis.com/v1/spaces/" + space + "/messages?token=" + token + "&key=" + key},
		{"token with a literal =",
			"https://chat.googleapis.com/v1/spaces/" + space + "/messages?key=" + key + "&token=" +
				strings.ReplaceAll(token, "%3D", "=")},
	} {
		got, err := ParseChatWebhook(c.raw)
		if err != nil {
			t.Errorf("%s: refused: %v", c.name, err)
			continue
		}
		if got != canonical {
			t.Errorf("%s: canonical form = %q, want %q", c.name, got, canonical)
		}
	}
}

func TestParseChatWebhookRefuses(t *testing.T) {
	const path = "/v1/spaces/" + space + "/messages"
	const query = "?key=" + key + "&token=" + token
	long := strings.Repeat("a", 300)
	for _, c := range []struct{ name, raw string }{
		{"empty", ""},
		{"blanks only", "  \t "},

		{"http", "http://chat.googleapis.com" + path + query},
		{"ftp", "ftp://chat.googleapis.com" + path + query},
		{"no scheme", "//chat.googleapis.com" + path + query},
		{"no scheme nor slashes", "chat.googleapis.com" + path + query},
		{"opaque", "https:chat.googleapis.com" + path + query},
		{"javascript", "javascript:alert(1)//chat.googleapis.com" + path + query},

		{"a host under another domain", "https://chat.googleapis.com.evil.example" + path + query},
		{"a host ending like it", "https://evilchat.googleapis.com" + path + query},
		{"the parent domain", "https://googleapis.com" + path + query},
		{"another top-level domain", "https://chat.googleapis.co" + path + query},
		{"a trailing dot", "https://chat.googleapis.com." + path + query},
		{"another Google API", "https://www.googleapis.com" + path + query},
		{"loopback", "https://127.0.0.1" + path + query},
		{"metadata address", "https://169.254.169.254" + path + query},
		{"IPv6 loopback", "https://[::1]" + path + query},
		{"localhost", "https://localhost" + path + query},
		{"no host", "https://" + path + query},

		{"port 443", "https://chat.googleapis.com:443" + path + query},
		{"another port", "https://chat.googleapis.com:8443" + path + query},
		{"an empty port", "https://chat.googleapis.com:" + path + query},

		{"the host as user", "https://chat.googleapis.com@evil.example" + path + query},
		{"a user", "https://evil.example@chat.googleapis.com" + path + query},
		{"a user and password", "https://u:p@chat.googleapis.com" + path + query},

		{"another API path", "https://chat.googleapis.com/v1/spaces/" + space + "/members" + query},
		{"no space", "https://chat.googleapis.com/v1/spaces//messages" + query},
		{"a trailing slash", "https://chat.googleapis.com" + path + "/" + query},
		{"a path beyond", "https://chat.googleapis.com" + path + "/../../other" + query},
		{"a parent segment", "https://chat.googleapis.com/v1/spaces/X/../" + space + "/messages" + query},
		{"a dot-dot space", "https://chat.googleapis.com/v1/spaces/../messages" + query},
		{"an encoded slash", "https://chat.googleapis.com/v1/spaces/X%2Fy/messages" + query},
		{"an encoded letter", "https://chat.googleapis.com/v1/spaces/%41AAA/messages" + query},
		{"an uppercase version", "https://chat.googleapis.com/V1/spaces/" + space + "/messages" + query},
		{"a version 2", "https://chat.googleapis.com/v2/spaces/" + space + "/messages" + query},
		{"no path", "https://chat.googleapis.com" + query},
		{"a dot in the space", "https://chat.googleapis.com/v1/spaces/a.b/messages" + query},
		{"a long space", "https://chat.googleapis.com/v1/spaces/" + long + "/messages" + query},

		{"no query", "https://chat.googleapis.com" + path},
		{"no key", "https://chat.googleapis.com" + path + "?token=" + token},
		{"no token", "https://chat.googleapis.com" + path + "?key=" + key},
		{"the key twice", "https://chat.googleapis.com" + path + query + "&key=" + key},
		{"the token twice", "https://chat.googleapis.com" + path + query + "&token=" + token},
		{"a thread key", "https://chat.googleapis.com" + path + query + "&threadKey=x"},
		{"a reply option", "https://chat.googleapis.com" + path + query +
			"&messageReplyOption=REPLY_MESSAGE_FALLBACK_TO_NEW_THREAD"},
		{"an empty key", "https://chat.googleapis.com" + path + "?key=&token=" + token},
		{"an empty token", "https://chat.googleapis.com" + path + "?key=" + key + "&token="},
		{"a dot in the key", "https://chat.googleapis.com" + path + "?key=a.b&token=" + token},
		{"a slash in the token", "https://chat.googleapis.com" + path + "?key=" + key + "&token=a%2Fb"},
		{"a long key", "https://chat.googleapis.com" + path + "?key=" + long + "&token=" + token},
		{"a long token", "https://chat.googleapis.com" + path + "?key=" + key + "&token=" + long},
		{"a semicolon", "https://chat.googleapis.com" + path + "?key=" + key + ";token=" + token},
		{"a bad escape", "https://chat.googleapis.com" + path + query + "%zz"},

		{"a fragment", canonical + "#x"},
		{"an empty fragment", canonical + "#"},
		{"a backslash", "https://chat.googleapis.com\\@evil.example" + path + query},
		{"a tab", "https://chat.googleapis.com" + path + "\t" + query},
		{"a newline", "https://chat.googleapis.com" + path + "\n" + query},
		{"a space", "https://chat.googleapis.com" + path + " " + query},
		{"a null byte", "https://chat.googleapis.com" + path + "\x00" + query},
	} {
		got, err := ParseChatWebhook(c.raw)
		if err == nil {
			t.Errorf("%s: accepted as %q", c.name, got)
			continue
		}
		if !errors.Is(err, errNotChatWebhook) {
			t.Errorf("%s: error %v is not errNotChatWebhook", c.name, err)
		}
		if strings.Contains(err.Error(), key) || strings.Contains(err.Error(), "evil") {
			t.Errorf("%s: the error quotes the URL: %v", c.name, err)
		}
	}
}

func TestLabelGivesNoToken(t *testing.T) {
	// The token decodes to ...X0yZ=, and the label ends with its last four characters.
	got := Label(store.Target{Medium: store.MediumGoogleChat, Address: canonical})
	if want := "space " + space + " · …0yZ="; got != want {
		t.Errorf("label = %q, want %q", got, want)
	}
	if strings.Contains(got, key) || strings.Contains(got, "Xy9z") {
		t.Errorf("label %q gives the key or the token", got)
	}
	if got := Label(store.Target{Medium: store.MediumEmail, Address: "a@example.org"}); got != "a@example.org" {
		t.Errorf("label of an address = %q", got)
	}
}

func TestGoogleChatPosts(t *testing.T) {
	var got struct {
		Text    string `json:"text"`
		CardsV2 []struct {
			Card struct {
				Sections []struct {
					Widgets []struct {
						TextParagraph struct {
							Text string `json:"text"`
						} `json:"textParagraph"`
					} `json:"widgets"`
				} `json:"sections"`
			} `json:"card"`
		} `json:"cardsV2"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json; charset=utf-8" {
			t.Errorf("request = %s %q", r.Method, r.Header.Get("Content-Type"))
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	m := Message{Subject: "subject", Text: "plain", HTML: `<font color="#ff8c1a">1 medium</font>`}
	if err := NewGoogleChat().post(context.Background(), srv.URL+"/?token=secret", "space X", m); err != nil {
		t.Fatal(err)
	}
	if got.Text != "*subject*" {
		t.Errorf("text = %q", got.Text)
	}
	if len(got.CardsV2) != 1 || got.CardsV2[0].Card.Sections[0].Widgets[0].TextParagraph.Text != m.HTML {
		t.Errorf("cards = %+v, want one paragraph of the HTML", got.CardsV2)
	}
}

func TestGoogleChatFailuresGiveNoToken(t *testing.T) {
	followed := false
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		followed = true
	}))
	defer elsewhere.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
		default:
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"error":{"message":"Invalid JSON payload"}}`))
		}
	}))
	defer srv.Close()
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()

	g := NewGoogleChat()
	for _, c := range []struct{ name, endpoint, want string }{
		{"an error status", srv.URL + "/?token=secret", "Invalid JSON payload"},
		{"a redirect", srv.URL + "/redirect?token=secret", "307"},
		{"no server", closed.URL + "/?token=secret", "space X"},
	} {
		err := g.post(context.Background(), c.endpoint, "space X", Message{Subject: "s"})
		if err == nil {
			t.Errorf("%s: no error", c.name)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not report %q", c.name, err, c.want)
		}
		if strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: error %q quotes the URL", c.name, err)
		}
	}
	if followed {
		t.Error("the redirect was followed")
	}
}

func TestGoogleChatSendValidates(t *testing.T) {
	err := NewGoogleChat().Send(context.Background(), "https://evil.example/v1/spaces/X/messages?key=k&token=t", Message{})
	if !errors.Is(err, errNotChatWebhook) {
		t.Errorf("sending to another host = %v, want errNotChatWebhook", err)
	}
}
