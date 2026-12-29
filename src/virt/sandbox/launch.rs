//! VIRT-08. One configuration beside copies of the Worker channel.
//! The file and the recorded start stay two states: the channel names neither
//! the product nor the configuration, so no link between them is reported.
use super::{hyperv::worker, *};

#[derive(Debug, Serialize)]
pub struct Launch {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    configuration_file: &'static str,
    launch: &'static str,
    product: &'static str,
    configuration_link: &'static str,
    starts: Vec<worker::Start>,
    configuration: Report,
    log: worker::Report,
}

pub(in crate::virt) fn read(configuration: Report, log: worker::Report) -> Launch {
    let starts = log.compute_starts();
    Launch {
        schema: "difiro.virt-sandbox-launch/1",
        version: VERSION,
        state: "incomplete",
        configuration_file: "present",
        launch: match (&starts, log.starts_in_scope()) {
            (_, false) => "outside_scope",
            (s, true) if s.is_empty() => "not_recorded_in_copies",
            _ => "compute_machine_start_recorded",
        },
        product: "not_named_in_channel",
        configuration_link: "not_established",
        starts,
        configuration,
        log,
    }
}

impl Launch {
    pub(in crate::virt) fn summary(&self) -> String {
        let mut s = format!(
            "Windows Sandbox · configuration file and start listed separately\nConfiguration file · present\nStart · {}\nLink between file and start · not determined, the log does not name the product or a .wsb file\n",
            match self.launch {
                "outside_scope" => "out of range",
                "not_recorded_in_copies" =>
                    "no record in the given copies, which does not prove there was no start",
                _ => "host recorded a compute service machine start",
            }
        );
        for start in &self.starts {
            s.push_str(&format!(
                "Machine {} · rows {}\n",
                start.vm_id,
                start
                    .rows
                    .iter()
                    .map(usize::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        s + &self.configuration.summary() + "\n" + &self.log.summary()
    }
}

#[cfg(test)]
mod tests;
