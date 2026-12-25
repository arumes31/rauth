package main

// messages holds the sign-in page strings per language. English is the
// fallback for any missing key or language.
var messages = map[string]map[string]string{ // #nosec G101 -- UI labels such as "Password", not credentials
	"en": {
		"signing_in_to":   "Signing in to",
		"account_created": "Account created. Sign in with your new username.",
		"username":        "Username",
		"username_ph":     "Enter username",
		"password":        "Password",
		"show_password":   "Show password",
		"access_system":   "Access System",
		"retry_in":        "retry in",
		"use_key":         "Use Security Key",
		"last_used_key":   "Last used on this device",
		"tries_left":      "Wrong password. %d tries left before a short lockout.",
		"verify_code":     "Verification Code",
		"verify_identity": "Verify Identity",
		"secure_session":  "Secure Session",
		"lost_device":     "Lost your device? Sign in with your password, then enter a recovery code instead of the verification code.",
		"lost_device_cta": "Lost your device?",
		"signed_in_as":    "Signing in as",
		"not_you":         "Not you?",
		"totp_hint":       "Paste or type the 6-digit code. A recovery code works here too.",
		"verifying":       "Verifying…",
		"signing_in":      "Signing in…",
		"remember_device": "Remember this device for 30 days",
	},
	"de": { // #nosec G101 -- UI labels, not credentials
		"signing_in_to":   "Anmeldung bei",
		"account_created": "Konto erstellt. Melden Sie sich mit dem neuen Benutzernamen an.",
		"username":        "Benutzername",
		"username_ph":     "Benutzername eingeben",
		"password":        "Passwort",
		"show_password":   "Passwort anzeigen",
		"access_system":   "Anmelden",
		"retry_in":        "erneut in",
		"use_key":         "Sicherheitsschlüssel verwenden",
		"last_used_key":   "Zuletzt auf diesem Gerät verwendet",
		"tries_left":      "Falsches Passwort. Noch %d Versuche bis zu einer kurzen Sperre.",
		"verify_code":     "Bestätigungscode",
		"verify_identity": "Identität bestätigen",
		"secure_session":  "Sichere Sitzung",
		"lost_device":     "Gerät verloren? Melde dich mit deinem Passwort an und gib statt des Bestätigungscodes einen Wiederherstellungscode ein.",
		"lost_device_cta": "Gerät verloren?",
		"signed_in_as":    "Anmeldung als",
		"not_you":         "Nicht du?",
		"totp_hint":       "6-stelligen Code einfügen oder eingeben. Ein Wiederherstellungscode funktioniert hier auch.",
		"verifying":       "Wird geprüft…",
		"signing_in":      "Anmeldung…",
		"remember_device": "Dieses Gerät 30 Tage merken",
	},
}

// translate returns the string for key in lang, falling back to English and
// then to the key itself so a missing entry is visible but never fatal.
func translate(lang, key string) string {
	if s, ok := messages[lang][key]; ok {
		return s
	}
	if s, ok := messages["en"][key]; ok {
		return s
	}
	return key
}
