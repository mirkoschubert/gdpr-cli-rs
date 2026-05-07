use crate::report::model::ReportModel;

pub fn to_json(model: &ReportModel) -> anyhow::Result<String> {
    Ok(serde_json::to_string_pretty(model)?)
}
