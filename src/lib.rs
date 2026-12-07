//! Data protection assessments under the US state privacy laws for Laravel for Rust: for
//! processing that presents a heightened risk of harm to consumers (targeted advertising, sale,
//! profiling, sensitive data), weigh the benefits against the risks (likelihood x impact, 1 to 3,
//! LINDDUN threats) before and after the safeguards, approve it and review it periodically.
//! [`candidates`] lists the activities that likely need one.

use laravel::config::{Config, Env};
use laravel::console::clap;
use laravel::container::Registrar;
use laravel::db::{Json, col};
use laravel::foundation::ServiceProvider;
use laravel::model::{create, model, update};
use laravel::time::{Span, Timestamp, tz::TimeZone};
use laravel_rust_us_privacy::DataCategory;
use laravel_rust_us_privacy_notices::ProcessingActivity;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const DRAFT: &str = "draft";
pub const APPROVED: &str = "approved";

/// LINDDUN privacy threat categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Threat {
    Linking,
    Identifying,
    NonRepudiation,
    Detecting,
    DataDisclosure,
    Unawareness,
    NonCompliance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

impl RiskLevel {
    /// likelihood x impact: 6 or more is high, 3 or more medium, else low.
    ///
    /// # Errors
    ///
    /// When either is outside 1..=3.
    pub fn score(likelihood: u8, impact: u8) -> laravel::Result<Self> {
        if !(1..=3).contains(&likelihood) || !(1..=3).contains(&impact) {
            return Err(laravel::Error::msg(format!(
                "Likelihood and impact go from 1 to 3, got {likelihood} x {impact}."
            )));
        }
        Ok(match likelihood * impact {
            6.. => Self::High,
            3.. => Self::Medium,
            _ => Self::Low,
        })
    }
}

/// A risk as stored. The residual values (after the measures) default to the initial ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Risk {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threat: Option<Threat>,
    pub likelihood: u8,
    pub impact: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measures: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residual_likelihood: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residual_impact: Option<u8>,
}

impl Risk {
    #[must_use]
    pub fn new(title: impl Into<String>, likelihood: u8, impact: u8) -> Self {
        Self {
            title: title.into(),
            threat: None,
            likelihood,
            impact,
            measures: None,
            residual_likelihood: None,
            residual_impact: None,
        }
    }

    #[must_use]
    pub fn threat(mut self, threat: Threat) -> Self {
        self.threat = Some(threat);
        self
    }

    /// The measures taken and the likelihood and impact left after them.
    #[must_use]
    pub fn mitigated(mut self, measures: impl Into<String>, likelihood: u8, impact: u8) -> Self {
        self.measures = Some(measures.into());
        self.residual_likelihood = Some(likelihood);
        self.residual_impact = Some(impact);
        self
    }

    /// # Errors
    ///
    /// When a likelihood or impact is outside 1..=3.
    pub fn level(&self) -> laravel::Result<RiskLevel> {
        RiskLevel::score(self.likelihood, self.impact)
    }

    /// # Errors
    ///
    /// When a likelihood or impact is outside 1..=3.
    pub fn residual_level(&self) -> laravel::Result<RiskLevel> {
        RiskLevel::score(
            self.residual_likelihood.unwrap_or(self.likelihood),
            self.residual_impact.unwrap_or(self.impact),
        )
    }
}

/// What an assessment says. Changing it after approval sends it back to draft.
#[derive(Debug, Clone, Default)]
pub struct Content {
    pub title: String,
    pub processing_activity_id: Option<i64>,
    /// The processing and the data it collects.
    pub description: Option<String>,
    /// Benefits to the controller, the consumer, other stakeholders and the public.
    pub benefits: Option<String>,
    /// Necessity and proportionality.
    pub necessity: Option<String>,
    pub risks: Vec<Risk>,
}

/// Data protection assessment for processing that presents a heightened risk of harm to
/// consumers: the benefits weighed against the risks, as mitigated by the safeguards.
#[model(table = "us_privacy_assessments")]
pub struct DataProtectionAssessment {
    pub id: i64,
    pub title: String,
    pub processing_activity_id: Option<i64>,
    pub description: Option<String>,
    pub benefits: Option<String>,
    pub necessity: Option<String>,
    pub risks: Option<Json<Vec<Risk>>>,
    /// [`DRAFT`] or [`APPROVED`].
    pub status: String,
    pub approved_at: Option<Timestamp>,
    pub approved_by: Option<String>,
    pub next_review_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl DataProtectionAssessment {
    #[must_use]
    pub fn risk_list(&self) -> &[Risk] {
        self.risks.as_ref().map_or(&[], |risks| risks.0.as_slice())
    }

    /// The highest risk level, after the measures (`residual`) or before. `None` without risks.
    ///
    /// # Errors
    ///
    /// When a stored likelihood or impact is outside 1..=3.
    pub fn highest_risk(&self, residual: bool) -> laravel::Result<Option<RiskLevel>> {
        let mut highest = None;
        for risk in self.risk_list() {
            let level = if residual {
                risk.residual_level()?
            } else {
                risk.level()?
            };
            highest = highest.max(Some(level));
        }
        Ok(highest)
    }

    #[must_use]
    pub fn is_approved(&self) -> bool {
        self.status == APPROVED
    }

    #[must_use]
    pub fn is_review_due(&self) -> bool {
        self.is_approved() && self.next_review_at.is_some_and(|at| at < Timestamp::now())
    }
}

/// Package config.
#[derive(Debug, Clone)]
pub struct AssessmentsConfig {
    /// `US_PRIVACY_ASSESSMENTS_REVIEW_EVERY`, default `1 year` (Colorado expects a yearly review
    /// of profiling assessments) (any span: `6 months`, `P1Y`).
    pub review_every: Span,
}

fn validate(risks: &[Risk]) -> laravel::Result<()> {
    for risk in risks {
        risk.level()?;
        risk.residual_level()?;
    }
    Ok(())
}

/// Start an assessment, as a draft.
///
/// # Errors
///
/// When a risk is scored outside 1..=3, or the insert fails.
pub async fn draft(content: Content) -> laravel::Result<DataProtectionAssessment> {
    validate(&content.risks)?;
    create!(DataProtectionAssessment {
        title: content.title,
        processing_activity_id: content.processing_activity_id,
        description: content.description,
        benefits: content.benefits,
        necessity: content.necessity,
        risks: Some(Json(content.risks)),
        status: DRAFT,
        approved_at: None::<Timestamp>,
        approved_by: None::<String>,
        next_review_at: None::<Timestamp>,
    })
    .await
}

/// Replace the content. An approved assessment goes back to draft: it must be approved again.
///
/// # Errors
///
/// When a risk is scored outside 1..=3, or the update fails.
pub async fn revise(
    assessment: &mut DataProtectionAssessment,
    content: Content,
) -> laravel::Result<()> {
    validate(&content.risks)?;
    update!(assessment {
        title: content.title,
        processing_activity_id: content.processing_activity_id,
        description: content.description,
        benefits: content.benefits,
        necessity: content.necessity,
        risks: Some(Json(content.risks)),
        status: DRAFT.to_owned(),
        approved_at: None,
        approved_by: None,
        next_review_at: None,
    })
    .await
}

/// Approve, with the next review after `review_every`.
///
/// # Errors
///
/// Without any assessed risk, or when the update fails.
pub async fn approve(assessment: &mut DataProtectionAssessment, by: &str) -> laravel::Result<()> {
    if assessment.risk_list().is_empty() {
        return Err(laravel::Error::msg(format!(
            "Assess at least one risk before approving [{}].",
            assessment.title
        )));
    }
    let every = laravel::config::config()
        .section::<AssessmentsConfig>()
        .review_every;
    let next = Timestamp::now()
        .to_zoned_datetime(TimeZone::UTC)
        .checked_add(every)?
        .timestamp();
    update!(assessment {
        status: APPROVED.to_owned(),
        approved_at: Some(Timestamp::now()),
        approved_by: Some(by.to_owned()),
        next_review_at: Some(next),
    })
    .await
}

/// Approved assessments past their review date.
///
/// # Errors
///
/// When the query fails.
pub async fn due_for_review() -> laravel::Result<Vec<DataProtectionAssessment>> {
    DataProtectionAssessment::query()
        .filter(col("status").eq(APPROVED) & col("next_review_at").lt(Timestamp::now()))
        .order_by(DataProtectionAssessment::next_review_at.asc())
        .get()
        .await
}

/// A processing activity without an assessment that the state laws require one for: targeted
/// advertising (`targeted_advertising`), sale of personal data (`sale`), profiling (`profiling`)
/// and processing of sensitive data (`sensitive_data`). Other processing with a heightened risk of
/// harm still needs your judgment.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub activity: ProcessingActivity,
    pub reasons: Vec<&'static str>,
}

/// # Errors
///
/// When a query fails.
pub async fn candidates() -> laravel::Result<Vec<Candidate>> {
    let inventory = laravel_rust_us_privacy::privacy::inventory();
    let models_where = |keep: &dyn Fn(&std::collections::BTreeMap<String, String>) -> bool| {
        inventory
            .iter()
            .filter(|row| keep(row))
            .filter_map(|row| row.get("model").cloned())
            .collect::<Vec<String>>()
    };
    let yes = |row: &std::collections::BTreeMap<String, String>, key: &str| {
        row.get(key).map(String::as_str) == Some("true")
    };
    let triggers = [
        (
            "targeted_advertising",
            models_where(&|row| yes(row, "targeted_advertising")),
        ),
        ("sale", models_where(&|row| yes(row, "sold"))),
        ("profiling", models_where(&|row| yes(row, "profiling"))),
        (
            "sensitive_data",
            models_where(&|row| {
                row.get("category").map(String::as_str) == Some(DataCategory::Sensitive.as_str())
            }),
        ),
    ];
    let assessed: Vec<i64> = DataProtectionAssessment::query()
        .get()
        .await?
        .into_iter()
        .filter_map(|assessment| assessment.processing_activity_id)
        .collect();
    let activities = ProcessingActivity::query()
        .order_by(ProcessingActivity::name.asc())
        .get()
        .await?;
    Ok(activities
        .into_iter()
        .filter(|activity| !assessed.contains(&activity.id))
        .filter_map(|activity| {
            let models = activity
                .models
                .as_ref()
                .map(|m| m.0.clone())
                .unwrap_or_default();
            let reasons: Vec<&'static str> = triggers
                .iter()
                .filter(|(_, hits)| models.iter().any(|model| hits.contains(model)))
                .map(|(reason, _)| *reason)
                .collect();
            (!reasons.is_empty()).then_some(Candidate { activity, reasons })
        })
        .collect())
}

/// The assessment as JSON, each risk with its `level` and `residual_level`.
///
/// # Errors
///
/// When the activity query fails or a risk is scored outside 1..=3.
pub async fn export(assessment: &DataProtectionAssessment) -> laravel::Result<Value> {
    let activity = match assessment.processing_activity_id {
        Some(id) => ProcessingActivity::find(id)
            .await?
            .map(|activity| activity.name),
        None => None,
    };
    let mut risks = Vec::new();
    for risk in assessment.risk_list() {
        let mut value =
            serde_json::to_value(risk).map_err(|e| laravel::Error::msg(e.to_string()))?;
        value["level"] = json!(risk.level()?);
        value["residual_level"] = json!(risk.residual_level()?);
        risks.push(value);
    }
    Ok(json!({
        "title": assessment.title,
        "processing_activity": activity,
        "description": assessment.description,
        "benefits": assessment.benefits,
        "necessity": assessment.necessity,
        "risks": risks,
        "highest_residual_risk": assessment.highest_risk(true)?,
        "status": assessment.status,
        "approved_at": assessment.approved_at.map(|at| at.to_string()),
        "approved_by": assessment.approved_by,
        "next_review_at": assessment.next_review_at.map(|at| at.to_string()),
    }))
}

/// `us-privacy:assessments [--json]`: the assessments, then the activities still missing one.
#[derive(clap::Parser)]
#[command(
    name = "us-privacy:assessments",
    about = "List the data protection assessments and the processing activities that may still need one"
)]
pub struct AssessmentsCommand {
    /// Print every assessment as JSON.
    #[arg(long)]
    json: bool,
}

#[laravel::console::command]
impl AssessmentsCommand {
    async fn handle(self) -> laravel::Result<()> {
        let assessments = DataProtectionAssessment::query()
            .order_by(DataProtectionAssessment::title.asc())
            .get()
            .await?;
        if self.json {
            let mut all = Vec::new();
            for assessment in &assessments {
                all.push(export(assessment).await?);
            }
            println!("{:#}", Value::Array(all));
            return Ok(());
        }
        for assessment in &assessments {
            let due = if assessment.is_review_due() {
                " (review due)"
            } else {
                ""
            };
            let highest = assessment.highest_risk(true)?.map_or_else(
                || "-".to_owned(),
                |level| format!("{level:?}").to_lowercase(),
            );
            let next = assessment
                .next_review_at
                .map(|at| at.to_string())
                .unwrap_or_else(|| "-".into());
            println!(
                "#{} {} | {}{due} | {} risk(s) | highest residual {highest} | next review {next}",
                assessment.id,
                assessment.title,
                assessment.status,
                assessment.risk_list().len(),
            );
        }
        for candidate in candidates().await? {
            println!(
                "No data protection assessment for {}: {}",
                candidate.activity.name,
                candidate.reasons.join(", ")
            );
        }
        Ok(())
    }
}

/// Registers the `us_privacy_assessments` migration and `us-privacy:assessments`.
pub struct UsPrivacyAssessmentsServiceProvider;

impl ServiceProvider for UsPrivacyAssessmentsServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let review_every = env
            .get::<String>("US_PRIVACY_ASSESSMENTS_REVIEW_EVERY")
            .and_then(|text| text.parse::<Span>().ok())
            .unwrap_or_else(|| Span::new().years(1));
        config.set(AssessmentsConfig { review_every });
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations().add(migrations());
        app.commands().add::<AssessmentsCommand>();
    }
}

laravel::db::migrations!(fn migrations = "database/migrations");
