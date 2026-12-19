package cache

import "testing"

func TestDeleteDropsEntry(t *testing.T) {
	c := New()
	c.Set("hashicorp/terraform:1.9.2", MakeProxyRef("hashicorp/terraform:1.9.2"), nil)
	if c.ProxyRefFor("hashicorp/terraform:1.9.2") == "" {
		t.Fatal("expected entry after Set")
	}
	c.Delete("hashicorp/terraform:1.9.2")
	if got := c.ProxyRefFor("hashicorp/terraform:1.9.2"); got != "" {
		t.Fatalf("expected no entry after Delete, got %q", got)
	}
}
