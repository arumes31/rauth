package core

import "testing"

func TestTrustedDevices(t *testing.T) {
	setupPG(t)
	if err := CreateUser("dan", "Secret-Pass-1", "", false, ""); err != nil {
		t.Fatal(err)
	}
	token, err := CreateTrustedDevice("dan", currentGen(t, "dan"), "Firefox · Windows", "203.0.113.4")
	if err != nil {
		t.Fatal(err)
	}
	if !TrustedDeviceValid(token, "dan") {
		t.Fatal("new trusted device should be valid")
	}
	if TrustedDeviceValid(token, "someone-else") {
		t.Fatal("token must only work for its own user")
	}
	altered := token[:63] + map[bool]string{true: "1", false: "0"}[token[63] == '0']
	if TrustedDeviceValid(altered, "dan") {
		t.Fatal("altered token must not be valid")
	}
	list, err := ListTrustedDevices("dan")
	if err != nil || len(list) != 1 || list[0].LastUsedAt == nil {
		t.Fatalf("list = %+v, %v; want one used device", list, err)
	}

	// A password or 2FA reset bumps the generation and forgets every device.
	if _, err := BumpAuthGeneration("dan"); err != nil {
		t.Fatal(err)
	}
	if TrustedDeviceValid(token, "dan") {
		t.Fatal("device must be forgotten after an auth generation bump")
	}

	token2, _ := CreateTrustedDevice("dan", currentGen(t, "dan"), "", "")
	list, _ = ListTrustedDevices("dan")
	if ok, err := RevokeTrustedDevice("dan", list[0].ID); !ok || err != nil {
		t.Fatalf("revoke = %v, %v", ok, err)
	}
	if TrustedDeviceValid(token2, "dan") {
		t.Fatal("revoked device must not be valid")
	}
	if ok, _ := RevokeTrustedDevice("dan", "not-a-uuid"); ok {
		t.Fatal("invalid id must not revoke anything")
	}
}
