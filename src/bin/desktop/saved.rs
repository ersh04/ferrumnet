//! Saved network metadata and operating-system credential storage.

use std::{
    fs::{File, OpenOptions},
    io::Write,
    path::PathBuf,
};

use anyhow::{Context, Result};
use ferrumnet::protocol::Encryption;
use serde::{Deserialize, Serialize};

const SERVICE: &str = "org.ferrumnet.desktop";

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub(super) struct Network {
    pub server: String,
    pub name: String,
    #[serde(default)]
    pub encryption: Encryption,
}

impl Network {
    fn same_network(&self, other: &Self) -> bool {
        self.server == other.server && self.name == other.name
    }

    fn credential(&self) -> Result<keyring::Entry> {
        keyring::Entry::new(SERVICE, &format!("{} {}", self.server, self.name))
            .context("open the system credential store")
    }

    pub fn password(&self) -> Result<String> {
        self.credential()?
            .get_password()
            .context("read saved network password")
    }

    pub fn remember(&self, password: &str) -> Result<Vec<Self>> {
        let _lock = lock()?;
        let mut saved = read()?;
        self.credential()?
            .set_password(password)
            .context("save network password")?;
        if let Some(previous) = saved.iter_mut().find(|network| network.same_network(self)) {
            if previous.encryption != self.encryption {
                previous.encryption = self.encryption;
                write(&saved)?;
            }
        } else {
            saved.push(self.clone());
            saved.sort();
            write(&saved)?;
        }
        Ok(saved)
    }

    pub fn forget(&self) -> Result<Vec<Self>> {
        let _lock = lock()?;
        let mut saved = read()?;
        match self.credential()?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => {}
            Err(error) => return Err(error).context("delete saved network password"),
        }
        saved.retain(|network| !network.same_network(self));
        write(&saved)?;
        Ok(saved)
    }
}

#[derive(Default, Deserialize, Serialize)]
struct Saved {
    networks: Vec<Network>,
}

fn path() -> Result<PathBuf> {
    Ok(dirs::config_dir()
        .context("locate the user configuration directory")?
        .join("ferrumnet")
        .join("saved-networks.toml"))
}

pub(super) fn read() -> Result<Vec<Network>> {
    let path = path()?;
    match std::fs::read_to_string(&path) {
        Ok(contents) => Ok(toml::from_str::<Saved>(&contents)?.networks),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error).context("read saved networks"),
    }
}

fn lock() -> Result<File> {
    let path = path()?;
    let directory = path.parent().context("locate saved networks directory")?;
    std::fs::create_dir_all(directory)?;
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.join("saved-networks.lock"))?;
    file.lock().context("lock saved networks")?;
    Ok(file)
}

fn write(networks: &[Network]) -> Result<()> {
    let path = path()?;
    let directory = path.parent().context("locate saved networks directory")?;
    std::fs::create_dir_all(directory)?;
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    temporary.write_all(
        toml::to_string(&Saved {
            networks: networks.to_vec(),
        })?
        .as_bytes(),
    )?;
    temporary.persist(path).context("save network list")?;
    Ok(())
}
