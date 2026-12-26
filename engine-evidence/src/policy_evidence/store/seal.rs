//! Live reports only expose counters and the running digest. Sign groups on
//! publication and share the immutable catalog for every subsequent read.
use super::*;

impl WitnessStore {
    pub fn manifest(&self) -> Result<WitnessManifest> {
        let state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("policy witness lock poisoned"))?;
        Ok(state
            .sealed_manifest
            .clone()
            .unwrap_or_else(|| state.summary()))
    }

    pub fn sealed_manifest(&self) -> Result<WitnessManifest> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("policy witness lock poisoned"))?;
        if let Some(manifest) = &state.sealed_manifest {
            return Ok(manifest.clone());
        }
        let manifest = state.seal()?;
        state.sealed_manifest = Some(manifest.clone());
        Ok(manifest)
    }
}

impl State {
    pub(super) fn graph(&self) -> &ObservationGraph {
        self.sealed_manifest
            .as_ref()
            .and_then(WitnessManifest::graph)
            .unwrap_or(&self.graph)
    }

    fn summary(&self) -> WitnessManifest {
        let recorded = self.graph.sources.len() + self.graph.targets.len();
        WitnessManifest {
            version: if self.segmented.is_some() { 3 } else { 2 },
            artifact: self
                .path
                .file_name()
                .expect("witness filename")
                .to_string_lossy()
                .into_owned(),
            sha256: self.segmented.as_ref().map_or_else(
                || format!("sha256:{:x}", self.hasher.clone().finalize()),
                |writer| writer.first_digest(),
            ),
            observed: self.observed,
            recorded,
            omitted: self.omitted,
            complete: self.omitted == 0 && self.observed == recorded,
            ..Default::default()
        }
    }

    fn seal(&mut self) -> Result<WitnessManifest> {
        if let Some(writer) = &mut self.segmented {
            writer.flush()?;
            self.graph.segments = writer.segments();
        }
        for index in 0..self.graph.groups.len() {
            let group = &self.graph.groups[index];
            if group.authentication.is_empty() {
                let signature = v2::sign(
                    &self.key,
                    "candidate-group",
                    &(
                        &self.graph.session_id,
                        &self.graph.targets[group.target].id,
                        self.graph.group_sources(group)?,
                    ),
                )?;
                self.graph.groups[index].authentication = signature;
            }
        }
        let mut manifest = self.summary();
        manifest.sealed = true;
        if self.segmented.is_some() {
            manifest.externalize(&self.path, &self.key, &mut self.graph)?;
        } else {
            manifest.observations = Some(self.graph.clone());
            if !self.graph.key_envelope.is_empty() {
                manifest.observations.as_mut().unwrap().authentication =
                    v2::manifest_signature(&manifest, &self.key)?;
            }
        }
        Ok(manifest)
    }
}
