package pruner_test

import (
	"strings"
	"testing"

	"github.com/galtops/galt/internal/pruner"
)

func TestRedactSecretsAndMaskHomePaths(t *testing.T) {
	raw := strings.Join([]string{
		"config loaded from /home/operator/prod/app.yaml and /Users/opsadmin/.env",
		"OPENAI_API_KEY=sk-proj-1234567890abcdef1234567890",
		"ANTHROPIC_API_KEY=sk-ant-api03-abcdef1234567890abcdef1234",
		"AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
		"GOOGLE_KEY=AIzaSyA1234567890abcdefGHIJKLMN",
		"GH=ghp_1234567890abcdef1234567890abcdef",
		"SLACK=xoxb-1234567890-1234567890-abcdef123456",
		"STRIPE=sk_live_51H1234567890abcdef123456",
		"database_password = \"SuperSecretPostgresProdPassword!2026\"",
		"redis.auth_token: ' r3d1s_prod_998877665544 '",
		"Authorization: Bearer tok_live_99887766554433221100",
		"GALT_CUST_PRIV=galt-x25519-priv:0123456789abcdef0123456789abcdef01234567890=",
		"GALT_SIG_PRIV=galt-ed25519-priv:galtops-release-2026-01:0123456789abcdef0123456789abcdef01234567890=",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestkeymaterial\n-----END RSA PRIVATE KEY-----",
		// Safe code & public key references that MUST NOT be corrupted:
		"GALT_CUST_PUB=galt-x25519-pub:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"api_key = os.Getenv(\"MY_API_KEY\")",
		"password = $DB_PASSWORD",
	}, "\n")

	clean, count := pruner.SanitizeContextText(raw)
	if count < 10 {
		t.Fatalf("expected >= 10 redacted secrets, got %d\nclean:\n%s", count, clean)
	}
	if leaked := pruner.CountLeakedSecrets(clean); leaked != 0 {
		t.Fatalf("CountLeakedSecrets = %d, want 0\nclean:\n%s", leaked, clean)
	}
	for _, forbidden := range []string{
		"/home/operator/",
		"/Users/opsadmin/",
		"sk-proj-1234567890",
		"sk-ant-api03",
		"AKIAIOSFODNN7EXAMPLE",
		"AIzaSyA1234567890",
		"ghp_1234567890",
		"xoxb-1234567890",
		"sk_live_51H",
		"SuperSecretPostgresProdPassword",
		"tok_live_99887766554433221100",
		"galt-x25519-priv:",
		"galt-ed25519-priv:",
		"MIIEowIBAAKCAQEAtestkeymaterial",
	} {
		if strings.Contains(clean, forbidden) {
			t.Fatalf("redacted output still leaked %q:\n%s", forbidden, clean)
		}
	}
	if !strings.Contains(clean, "~/prod/app.yaml") || !strings.Contains(clean, "os.Getenv") || !strings.Contains(clean, "galt-x25519-pub:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=") {
		t.Fatalf("expected home mask ~/prod/app.yaml, intact code env reference, and intact public key:\n%s", clean)
	}
}

func TestIsSensitiveCredentialPath(t *testing.T) {
	sensitive := []string{
		".env",
		".env.local",
		".env.production",
		"config/.env",
		"id_rsa",
		"id_ed25519",
		"cartridge.key",
		"keys/customer.key",
		"certs/server.key",
		"tls/ca.pem",
		"kubeconfig",
		"cluster.kubeconfig",
		".kube/config",
		".aws/credentials",
		".vagrant/machines/cp1/libvirt/private_key",
		"lab/.vagrant/machines/worker1/libvirt/private_key",
		"service-account-prod.json",
		"credentials.json",
		"application_default_credentials.json",
		".claude/settings.json",
		".netrc",
	}
	for _, p := range sensitive {
		if !pruner.IsSensitiveCredentialPath(p) {
			t.Errorf("IsSensitiveCredentialPath(%q) = false, want true", p)
		}
	}

	nonSensitive := []string{
		"",
		".env.example",
		".env.sample",
		".env.template",
		".env.dist",
		"config/.env.example",
		"incident.log",
		"Vagrantfile",
		"main.go",
		"internal/auth/key_rotation.go",
		"deploy/service.yaml",
	}
	for _, p := range nonSensitive {
		if pruner.IsSensitiveCredentialPath(p) {
			t.Errorf("IsSensitiveCredentialPath(%q) = true, want false", p)
		}
	}
}

func TestRedactConnURIPWDPathsAndGuestHomePreservation(t *testing.T) {
	raw := strings.Join([]string{
		"DATABASE_URL=postgres://admin:Sup3rS3cretPgPass!2026@db.internal:5432/claims",
		"REDIS_URL=redis://:r3d1s_pr0d_secret_99@10.0.0.8:6379/0",
		"MONGO_URL=mongodb+srv://svc:M0ngoClusterPass88@cluster0.example.net/app",
		"SAFE_URI=postgres://app:$DB_PASSWORD@localhost:5432/app",
		"PWD=/home/operator/repos/galt",
		"VAGRANT_PWD=/home/vagrant/k8s-cluster",
		"rel_pwd=./ansible/roles",
		"db_pwd = \"RealDatabaseSecretPassword99!\"",
		"guest paths: /home/vagrant/.kube/config /home/postgres/pgdata /home/ubuntu/deploy.sh /home/appuser/server",
	}, "\n")

	clean, count := pruner.SanitizeContextText(raw)
	if count != 4 {
		t.Fatalf("SanitizeContextText redacted count = %d, want 4\nclean:\n%s", count, clean)
	}
	if leaked := pruner.CountLeakedSecrets(clean); leaked != 0 {
		t.Fatalf("CountLeakedSecrets = %d, want 0\nclean:\n%s", leaked, clean)
	}

	for _, forbidden := range []string{
		"Sup3rS3cretPgPass!2026",
		"r3d1s_pr0d_secret_99",
		"M0ngoClusterPass88",
		"RealDatabaseSecretPassword99!",
		"/home/operator/",
	} {
		if strings.Contains(clean, forbidden) {
			t.Fatalf("sanitized text leaked %q:\n%s", forbidden, clean)
		}
	}

	for _, want := range []string{
		"postgres://admin:[REDACTED_URI_SECRET]@db.internal:5432/claims",
		"redis://:[REDACTED_URI_SECRET]@10.0.0.8:6379/0",
		"mongodb+srv://svc:[REDACTED_URI_SECRET]@cluster0.example.net/app",
		"postgres://app:$DB_PASSWORD@localhost:5432/app",
		"PWD=~/repos/galt",
		"VAGRANT_PWD=/home/vagrant/k8s-cluster",
		"rel_pwd=./ansible/roles",
		"/home/vagrant/.kube/config",
		"/home/postgres/pgdata",
		"/home/ubuntu/deploy.sh",
		"/home/appuser/server",
	} {
		if !strings.Contains(clean, want) {
			t.Errorf("expected sanitized text to preserve/format %q, got:\n%s", want, clean)
		}
	}
}

func TestRedactPreservesK8sDBSecretResourceNamesWhileScrubbingRealDBSecrets(t *testing.T) {
	raw := "dbSecret: 'tasks-db-app'\ndbSecretKey: 'jdbc-uri'\ndb_secret: \"postgres-prod-secret\"\ndbSecret: 'S3cr3tPr0dDatabaseKey99!'\ndbSecretKey: 'Sup3rS3cretApiKeyValue99'"
	clean, count := pruner.SanitizeContextText(raw)
	if count != 2 {
		t.Fatalf("redacted count = %d, want 2\nclean:\n%s", count, clean)
	}
	if !strings.Contains(clean, "dbSecret: 'tasks-db-app'") ||
		!strings.Contains(clean, "dbSecretKey: 'jdbc-uri'") ||
		!strings.Contains(clean, "db_secret: \"postgres-prod-secret\"") {
		t.Fatalf("expected k8s secret object/field names preserved, got:\n%s", clean)
	}
	if strings.Contains(clean, "S3cr3tPr0dDatabaseKey99!") || strings.Contains(clean, "Sup3rS3cretApiKeyValue99") {
		t.Fatalf("expected literal dbSecret credentials scrubbed, got:\n%s", clean)
	}
}
