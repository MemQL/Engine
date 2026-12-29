package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
)

func setAll(t *testing.T, values map[string]string) {
	t.Helper()
	for _, name := range []string{URLEnv, InstanceEnv, KeysEnv, OnlyTellEnv} {
		t.Setenv(name, values[name])
	}
}

func goodSettings(t *testing.T) map[string]string {
	t.Helper()
	_, one := newKey(t, "one")
	_, two := newKey(t, "two")
	return map[string]string{
		URLEnv:      "https://licensor.example.test",
		InstanceEnv: here,
		KeysEnv:     "one:" + base64.StdEncoding.EncodeToString(one["one"]) + ", two:" + base64.StdEncoding.EncodeToString(two["two"]) + "\n",
	}
}

func TestWithoutALicensorNothingIsSet(t *testing.T) {
	setAll(t, nil)
	s, err := FromEnv()
	if err != nil || s.Named() {
		t.Fatalf("%+v, %v", s, err)
	}
}

func TestTheSettingsAreRead(t *testing.T) {
	values := goodSettings(t)
	setAll(t, values)
	s, err := FromEnv()
	if err != nil || !s.Named() || s.URL != values[URLEnv] || s.Instance != here || len(s.Keys) != 2 || s.OnlyTell {
		t.Fatalf("%+v, %v", s, err)
	}
	if got := s.Address(); got != "https://licensor.example.test/licenses/v1/"+here {
		t.Errorf("it is fetched from %s", got)
	}
	values[OnlyTellEnv], values[URLEnv] = "on", "https://licensor.example.test/under/"
	setAll(t, values)
	if s, err = FromEnv(); err != nil || !s.OnlyTell || s.Address() != "https://licensor.example.test/under/licenses/v1/"+here {
		t.Errorf("%+v, %v", s, err)
	}
}

// All of the three or none, and each as it has to be. What is said names the setting, and
// holds nothing of its value.
func TestASettingThatIsWrongIsRefused(t *testing.T) {
	public := base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))
	for name, c := range map[string]struct{ setting, value string }{
		"no address":              {URLEnv, ""},
		"no instance":             {InstanceEnv, ""},
		"no keys":                 {KeysEnv, ""},
		"an address without tls":  {URLEnv, "http://licensor.example.test"},
		"an address with a user":  {URLEnv, "https://somebody:hidden@licensor.example.test"},
		"an address with a query": {URLEnv, "https://licensor.example.test/?a=hidden"},
		"no host":                 {URLEnv, "https:///hidden"},
		"a short instance":        {InstanceEnv, "hidden"},
		"an instance with a path": {InstanceEnv, "../../" + here},
		"a key without a name":    {KeysEnv, ":" + public},
		"a key that is none":      {KeysEnv, "one:hidden"},
		"a private key":           {KeysEnv, "one:" + base64.StdEncoding.EncodeToString(make([]byte, ed25519.PrivateKeySize))},
		"a name twice":            {KeysEnv, "one:" + public + ",one:" + base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))},
		"a key twice":             {KeysEnv, "one:" + public + ",two:" + public},
		"another word":            {OnlyTellEnv, "hidden"},
	} {
		values := goodSettings(t)
		values[c.setting] = c.value
		setAll(t, values)
		if _, err := FromEnv(); err == nil || !strings.Contains(err.Error(), c.setting) || strings.Contains(err.Error(), "hidden") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
