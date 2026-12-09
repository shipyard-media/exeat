use anyhow::{anyhow, Context, Result};
use exeat_core::NAME;
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex, Once};

static CRYPTO: Once = Once::new();

pub fn install_crypto() {
    CRYPTO.call_once(|| {
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let _ = provider.install_default();
    });
}

pub struct CertificateAuthority {
    cert_pem: String,
    issuer: rcgen::Certificate,
    ca_key: KeyPair,
    cache: Mutex<Vec<(String, Arc<ServerConfig>)>>,
}

impl CertificateAuthority {
    pub fn generate() -> Result<Self> {
        install_crypto();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, format!("{NAME} local ca"));
        params.distinguished_name = dn;
        let key = KeyPair::generate().context("generate ca key")?;
        let issuer = params.self_signed(&key).context("self-sign ca")?;
        Ok(Self {
            cert_pem: issuer.pem(),
            issuer,
            ca_key: key,
            cache: Mutex::new(Vec::new()),
        })
    }

    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    pub fn write_files(&self, dir: &Path) -> Result<(std::path::PathBuf, std::path::PathBuf)> {
        fs::create_dir_all(dir)?;
        let cert_path = dir.join("ca.crt");
        let key_path = dir.join("ca.key");
        fs::write(&cert_path, &self.cert_pem)?;
        let mut key_file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&key_path)
            .context("open ca key")?;
        key_file.write_all(self.ca_key.serialize_pem().as_bytes())?;
        Ok((cert_path, key_path))
    }

    pub fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>> {
        let mut cache = self.cache.lock().expect("ca cache");
        if let Some((_, config)) = cache.iter().find(|(name, _)| name == host) {
            return Ok(Arc::clone(config));
        }
        let mut params = CertificateParams::new(vec![host.to_string()])
            .map_err(|err| anyhow!("leaf params for {host}: {err}"))?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host);
        params.distinguished_name = dn;
        let key = KeyPair::generate().context("leaf key")?;
        let cert = params
            .signed_by(&key, &self.issuer, &self.ca_key)
            .map_err(|err| anyhow!("sign leaf for {host}: {err}"))?;
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .map_err(|err| anyhow!("rustls server config: {err}"))?;
        let config = Arc::new(config);
        cache.push((host.to_string(), Arc::clone(&config)));
        Ok(config)
    }
}
