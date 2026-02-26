const QUESTION_TIME_BENCHMARKS = {
	CLOZE: 75,
	MULTIPLE_MATCH: 90,
	THINKING: 90,
	WRITING: 1200,
	DEFAULT: 80,
};

const DRILL_TEMPLATES = {
	VOCAB_DEFICIENCY: {
		drill_type: 'Vocabulary precision drill',
		training_goal: 'Improve word-level meaning precision in cloze contexts',
		instructions: 'Run synonym contrast and context-fit selection sets with strict time limits.',
		target_metric: 'cloze_vocab_accuracy_pct',
		target_value: 85,
		frequency_per_week: 4,
		estimated_minutes: 25,
	},
	LOGIC_CONNECTOR: {
		drill_type: 'Logical connector transitions',
		training_goal: 'Correctly select discourse connectors under pressure',
		instructions: 'Practice transition mapping from sentence intent to connector families.',
		target_metric: 'connector_accuracy_pct',
		target_value: 85,
		frequency_per_week: 4,
		estimated_minutes: 20,
	},
	GRAMMAR_MISAPPLICATION: {
		drill_type: 'Grammar correction sprint',
		training_goal: 'Reduce grammar-choice errors in constrained contexts',
		instructions: 'Run targeted grammar pattern drills and quick correction rounds.',
		target_metric: 'grammar_accuracy_pct',
		target_value: 88,
		frequency_per_week: 3,
		estimated_minutes: 20,
	},
	CONTEXTUAL_INFERENCE: {
		drill_type: 'Inference anchoring drill',
		training_goal: 'Improve evidence-based contextual inference',
		instructions: 'Answer inference questions and justify each choice with explicit evidence.',
		target_metric: 'inference_accuracy_pct',
		target_value: 82,
		frequency_per_week: 4,
		estimated_minutes: 30,
	},
	TIME_PRESSURE_DECISION: {
		drill_type: 'Timed decision calibration',
		training_goal: 'Maintain answer quality under time pressure',
		instructions: 'Use short timed sets and post-set pace reflection.',
		target_metric: 'timed_accuracy_pct',
		target_value: 80,
		frequency_per_week: 5,
		estimated_minutes: 15,
	},
	MISREAD_QUESTION_FOCUS: {
		drill_type: 'Question focus extraction',
		training_goal: 'Identify demand words and constraints accurately',
		instructions: 'Mark question intent before answering and validate against rubric.',
		target_metric: 'focus_alignment_pct',
		target_value: 90,
		frequency_per_week: 3,
		estimated_minutes: 20,
	},
	OVER_INFERENCE: {
		drill_type: 'Inference boundary control',
		training_goal: 'Avoid unsupported inference leaps',
		instructions: 'Classify options as text-supported vs inferred vs over-inferred.',
		target_metric: 'evidence_alignment_pct',
		target_value: 88,
		frequency_per_week: 3,
		estimated_minutes: 25,
	},
	DISTRACTOR_ATTRACTION: {
		drill_type: 'Distractor resistance set',
		training_goal: 'Reduce distractor-driven wrong choices',
		instructions: 'Run elimination-first MCQ practice with distractor labeling.',
		target_metric: 'distractor_error_pct',
		target_value: 12,
		frequency_per_week: 4,
		estimated_minutes: 20,
	},
	SLOW_SCANNING: {
		drill_type: 'Scanning speed intervals',
		training_goal: 'Increase retrieval speed without accuracy loss',
		instructions: 'Train passage scanning intervals with timed checkpoints.',
		target_metric: 'scan_time_seconds',
		target_value: 55,
		frequency_per_week: 4,
		estimated_minutes: 15,
	},
	EVIDENCE_MISALIGNMENT: {
		drill_type: 'Evidence alignment review',
		training_goal: 'Match answer choices to explicit textual evidence',
		instructions: 'Annotate evidence lines for every selected answer.',
		target_metric: 'evidence_alignment_pct',
		target_value: 90,
		frequency_per_week: 3,
		estimated_minutes: 25,
	},
	LOGICAL_SEQUENCING_GAP: {
		drill_type: 'Sequencing logic ladder',
		training_goal: 'Improve multi-step logical sequencing',
		instructions: 'Solve ordered logic sequences with step-by-step reconstruction.',
		target_metric: 'sequence_accuracy_pct',
		target_value: 85,
		frequency_per_week: 4,
		estimated_minutes: 25,
	},
	PATTERN_RECOGNITION_DELAY: {
		drill_type: 'Pattern recognition intervals',
		training_goal: 'Reduce time to identify pattern families',
		instructions: 'Practice timed pattern family identification and rule articulation.',
		target_metric: 'pattern_identification_time_seconds',
		target_value: 45,
		frequency_per_week: 4,
		estimated_minutes: 20,
	},
	ASSUMPTION_BIAS: {
		drill_type: 'Assumption check protocol',
		training_goal: 'Minimize assumption-driven reasoning errors',
		instructions: 'Use assumption checklist before finalizing answers.',
		target_metric: 'assumption_error_pct',
		target_value: 10,
		frequency_per_week: 3,
		estimated_minutes: 20,
	},
	MULTI_STEP_REASONING_OVERLOAD: {
		drill_type: 'Chunked reasoning ladder',
		training_goal: 'Handle complex multi-step tasks without overload',
		instructions: 'Break tasks into explicit reasoning chunks and verify intermediate states.',
		target_metric: 'multi_step_completion_pct',
		target_value: 80,
		frequency_per_week: 4,
		estimated_minutes: 30,
	},
	STRUCTURAL_WEAKNESS: {
		drill_type: 'Essay structure skeleton',
		training_goal: 'Strengthen writing structure clarity and coherence',
		instructions: 'Build rapid outlines before drafting and score structure checklist.',
		target_metric: 'structure_score_pct',
		target_value: 85,
		frequency_per_week: 3,
		estimated_minutes: 30,
	},
	ARGUMENT_DEPTH_INSUFFICIENCY: {
		drill_type: 'Argument depth expansion',
		training_goal: 'Develop deeper argumentation and support',
		instructions: 'Expand claim-evidence-reasoning chains with counterpoint responses.',
		target_metric: 'argument_depth_score_pct',
		target_value: 82,
		frequency_per_week: 3,
		estimated_minutes: 35,
	},
	PROMPT_MISINTERPRETATION: {
		drill_type: 'Prompt decoding drills',
		training_goal: 'Correctly interpret prompts before writing',
		instructions: 'Paraphrase prompt intent and constraints before outline stage.',
		target_metric: 'prompt_alignment_pct',
		target_value: 90,
		frequency_per_week: 3,
		estimated_minutes: 20,
	},
	IDEA_GENERATION_BOTTLENECK: {
		drill_type: 'Idea generation bursts',
		training_goal: 'Improve idea generation speed and variety',
		instructions: 'Use constrained brainstorming rounds with prompt lenses.',
		target_metric: 'ideas_per_5min',
		target_value: 6,
		frequency_per_week: 3,
		estimated_minutes: 20,
	},
	TIME_ALLOCATION_IMBALANCE: {
		drill_type: 'Writing time allocation map',
		training_goal: 'Balance planning, drafting, and revision time',
		instructions: 'Use fixed time split checkpoints with timer enforcement.',
		target_metric: 'time_allocation_adherence_pct',
		target_value: 85,
		frequency_per_week: 4,
		estimated_minutes: 20,
	},
	DEFAULT: {
		drill_type: 'Targeted corrective micro-drill',
		training_goal: 'Reduce dominant error recurrence',
		instructions: 'Practice short focused sets for this error type and review misses immediately.',
		target_metric: 'error_rate_pct',
		target_value: 15,
		frequency_per_week: 3,
		estimated_minutes: 20,
	},
};

const MODULE_SKILL_MAP = {
	READING_CLOZE: 'reading_cloze_mastery',
	READING_MULTIPLE_MATCH: 'reading_match_accuracy',
	THINKING_SKILLS: 'thinking_reasoning',
	WRITING: 'writing_composition',
};

const SAFE_BENCHMARK_CORRECT_PER_MIN = 0.8;

export const clamp = (value, min, max) => Math.min(max, Math.max(min, value));

const normalizeToken = (value) =>
	String(value || '')
		.trim()
		.toUpperCase()
		.replace(/[^A-Z0-9]+/g, '_')
		.replace(/^_+|_+$/g, '');

export const normalizeQuestionType = (questionType) => {
	const token = normalizeToken(questionType);
	if (token.includes('CLOZE')) return 'CLOZE';
	if (token.includes('MATCH')) return 'MULTIPLE_MATCH';
	if (token.includes('THINK')) return 'THINKING';
	if (token.includes('WRITE')) return 'WRITING';
	return 'DEFAULT';
};

export const getDifficultyFactor = (difficulty) => {
	const level = Number.isFinite(Number(difficulty)) ? Number(difficulty) : 3;
	return clamp(1 + (level - 3) * 0.15, 0.7, 1.3);
};

export const getTimeFactor = (questionType, timeSeconds) => {
	if (!Number.isFinite(Number(timeSeconds))) return 1.0;
	const benchmark = QUESTION_TIME_BENCHMARKS[normalizeQuestionType(questionType)] || QUESTION_TIME_BENCHMARKS.DEFAULT;
	return Number(timeSeconds) > benchmark ? 1.2 : 1.0;
};

export const computeWeightedError = ({ difficulty, question_type: questionType, time_seconds: timeSeconds }, defaultWeight) => {
	const baseWeight = Number.isFinite(Number(defaultWeight)) ? Number(defaultWeight) : 1;
	const weighted = baseWeight * getDifficultyFactor(difficulty) * getTimeFactor(questionType, timeSeconds);
	return Number(weighted.toFixed(6));
};

const deriveSkillCode = (taxonomyRow) => {
	if (!taxonomyRow) return 'general_reasoning';
	const moduleToken = normalizeToken(taxonomyRow.module);
	if (MODULE_SKILL_MAP[moduleToken]) return MODULE_SKILL_MAP[moduleToken];

	const subjectToken = normalizeToken(taxonomyRow.subject);
	if (subjectToken.includes('READ')) return 'reading_overall';
	if (subjectToken.includes('THINK')) return 'thinking_overall';
	if (subjectToken.includes('WRIT')) return 'writing_overall';
	return 'general_reasoning';
};

const urgencyFromDominance = (dominanceRatio) => {
	if (dominanceRatio >= 0.35) return 'HIGH';
	if (dominanceRatio >= 0.2) return 'MEDIUM';
	return 'LOW';
};

const computeSkillBalanceScore = (skillStats) => {
	if (!skillStats.length) return 0;
	const ratios = skillStats.map((row) => row.skill_ratio);
	const mean = ratios.reduce((sum, value) => sum + value, 0) / ratios.length;
	const variance = ratios.reduce((sum, value) => sum + (value - mean) ** 2, 0) / ratios.length;
	const stdDev = Math.sqrt(variance);
	return Number(clamp(100 - stdDev * 260, 0, 100).toFixed(2));
};

const computePredictedBand = ({ weightedErrorTotal, timeEfficiencyIndex, cognitiveLoadIndicator }) => {
	const stabilityScore = clamp(100 - weightedErrorTotal * 8, 0, 100);
	const composite = clamp(stabilityScore * 0.45 + timeEfficiencyIndex * 0.35 + (100 - cognitiveLoadIndicator) * 0.2, 0, 100);
	const low = Math.round(clamp(composite - 7, 0, 100));
	const high = Math.round(clamp(composite + 7, 0, 100));
	return { low, high };
};

export const computePlateauRisk = (latestSnapshots) => {
	if (!latestSnapshots || latestSnapshots.length < 3) return 'LOW';

	const ordered = [...latestSnapshots]
		.sort((a, b) => String(a.snapshot_date).localeCompare(String(b.snapshot_date)))
		.slice(-3);

	const cumulativeReduction = ordered.reduce((sum, row) => sum + Number(row.error_reduction_pct || 0), 0);
	const efficiencyDrift = Math.abs(Number(ordered[2].study_efficiency_score || 0) - Number(ordered[0].study_efficiency_score || 0));

	if (cumulativeReduction < 5 && efficiencyDrift < 3) return 'HIGH';
	if (cumulativeReduction < 10 || efficiencyDrift < 5) return 'MEDIUM';
	return 'LOW';
};

export const analyzeAttempts = ({ attempts, taxonomyById, previousSnapshots = [] }) => {
	const attemptRows = Array.isArray(attempts) ? attempts : [];
	const totalCount = attemptRows.length;
	const wrongAttempts = [];
	let correctCount = 0;
	let totalTimeSeconds = 0;
	let timeOverrunCount = 0;
	let inferenceErrors = 0;
	let multiStepErrors = 0;
	const errorMap = new Map();
	const skillMap = new Map();

	for (const attempt of attemptRows) {
		const isCorrect = Number(attempt.is_correct) === 1 || attempt.is_correct === true;
		totalTimeSeconds += Number(attempt.time_seconds || 0);
		if (getTimeFactor(attempt.question_type, attempt.time_seconds) > 1) timeOverrunCount += 1;

		if (isCorrect) {
			correctCount += 1;
			continue;
		}

		wrongAttempts.push(attempt);
		const taxonomy = taxonomyById.get(Number(attempt.error_type_id)) || null;
		const errorKey = Number(attempt.error_type_id) || 0;
		const weightedError = computeWeightedError(attempt, taxonomy?.default_weight || 1);

		if (taxonomy?.error_code && taxonomy.error_code.includes('INFERENCE')) inferenceErrors += 1;
		if (taxonomy?.error_code && taxonomy.error_code.includes('MULTI_STEP')) multiStepErrors += 1;

		const existingError = errorMap.get(errorKey) || {
			error_type_id: errorKey,
			error_code: taxonomy?.error_code || 'UNCLASSIFIED',
			label: taxonomy?.label || 'Unclassified Error',
			subject: taxonomy?.subject || 'GENERAL',
			module: taxonomy?.module || 'GENERAL',
			error_count: 0,
			weighted_score: 0,
		};
		existingError.error_count += 1;
		existingError.weighted_score += weightedError;
		errorMap.set(errorKey, existingError);

		const skillCode = deriveSkillCode(taxonomy);
		const existingSkill = skillMap.get(skillCode) || { skill_code: skillCode, weighted_score: 0 };
		existingSkill.weighted_score += weightedError;
		skillMap.set(skillCode, existingSkill);
	}

	const weightedErrorTotal = Array.from(errorMap.values()).reduce((sum, row) => sum + row.weighted_score, 0);
	const errorStats = Array.from(errorMap.values())
		.map((row) => {
			const dominanceRatio = weightedErrorTotal ? row.weighted_score / weightedErrorTotal : 0;
			return {
				...row,
				weighted_score: Number(row.weighted_score.toFixed(6)),
				dominance_ratio: Number(dominanceRatio.toFixed(6)),
				urgency_level: urgencyFromDominance(dominanceRatio),
			};
		})
		.sort((a, b) => b.weighted_score - a.weighted_score);

	const skillStats = Array.from(skillMap.values())
		.map((row) => {
			const ratio = weightedErrorTotal ? row.weighted_score / weightedErrorTotal : 0;
			return {
				skill_code: row.skill_code,
				skill_ratio: Number(ratio.toFixed(6)),
				urgency_level: urgencyFromDominance(ratio),
			};
		})
		.sort((a, b) => b.skill_ratio - a.skill_ratio);

	const wrongCount = wrongAttempts.length || 1;
	const cognitiveLoadIndicator = Number(
		clamp(
			((multiStepErrors / wrongCount) * 40 + (inferenceErrors / wrongCount) * 30 + (timeOverrunCount / (totalCount || 1)) * 30) *
				1.1,
			0,
			100,
		).toFixed(2),
	);

	const correctPerMinute = correctCount / Math.max(totalTimeSeconds / 60, 1);
	const timeEfficiencyIndex = Number(clamp((correctPerMinute / SAFE_BENCHMARK_CORRECT_PER_MIN) * 100, 0, 150).toFixed(2));

	const predictedBand = computePredictedBand({ weightedErrorTotal, timeEfficiencyIndex, cognitiveLoadIndicator });

	const previousWeightedTotal = Number(previousSnapshots?.[0]?.weighted_error_total || 0);
	const errorReductionPct =
		previousWeightedTotal > 0
			? Number((((previousWeightedTotal - weightedErrorTotal) / previousWeightedTotal) * 100).toFixed(2))
			: 0;

	const studyEfficiencyScore = Number(
		clamp(
			timeEfficiencyIndex * 0.7 +
				(100 - cognitiveLoadIndicator) * 0.2 +
				(100 - clamp(weightedErrorTotal * 10, 0, 100)) * 0.1,
			0,
			100,
		).toFixed(2),
	);

	const skillBalanceScore = computeSkillBalanceScore(skillStats);

	const projectedSnapshots = [
		{
			snapshot_date: new Date().toISOString().slice(0, 10),
			error_reduction_pct: errorReductionPct,
			study_efficiency_score: studyEfficiencyScore,
		},
		...(previousSnapshots || []),
	].slice(0, 3);

	const plateauRisk = computePlateauRisk(projectedSnapshots);

	return {
		errorStats,
		skillStats,
		cognitive_load_indicator: cognitiveLoadIndicator,
		time_efficiency_index: timeEfficiencyIndex,
		predicted_band_low: predictedBand.low,
		predicted_band_high: predictedBand.high,
		plateau_risk: plateauRisk,
		weighted_error_total: Number(weightedErrorTotal.toFixed(6)),
		error_reduction_pct: errorReductionPct,
		skill_balance_score: skillBalanceScore,
		study_efficiency_score: studyEfficiencyScore,
	};
};

const fallbackTemplateFor = (errorCode) => DRILL_TEMPLATES[errorCode] || DRILL_TEMPLATES.DEFAULT;

export const buildPrescription = ({ analysisErrorStats, plan }) => {
	const sorted = [...analysisErrorStats].sort((a, b) => b.weighted_score - a.weighted_score);
	const limit = plan === 'FREE' ? 3 : 5;
	const selected = sorted.slice(0, limit);

	const items = selected.map((row, index) => {
		const template = fallbackTemplateFor(row.error_code);
		const dominance = Number(row.dominance_ratio || 0);
		const stretch = dominance >= 0.35 ? 1 : dominance >= 0.2 ? 0 : -1;

		return {
			priority_rank: index + 1,
			error_type_id: row.error_type_id,
			error_code: row.error_code,
			drill_type: template.drill_type,
			training_goal: template.training_goal,
			instructions: template.instructions,
			target_metric: template.target_metric,
			target_value: template.target_value,
			frequency_per_week: Math.max(2, template.frequency_per_week + stretch),
			estimated_minutes: template.estimated_minutes,
			status: 'todo',
		};
	});

	const expectedImprovementPct = Number(
		clamp(
			items.reduce((sum, item) => sum + item.frequency_per_week, 0) * 1.1 +
				selected.reduce((sum, row) => sum + Number(row.dominance_ratio || 0) * 12, 0),
			4,
			35,
		).toFixed(2),
	);

	const recommendedReps =
		items.length > 0
			? Number((items.reduce((sum, item) => sum + item.frequency_per_week, 0) / items.length).toFixed(2))
			: 0;

	const summary =
		items.length > 0
			? `Focus on ${items[0].drill_type} first, then complete remaining high-priority drills to reduce dominant error clusters.`
			: 'No urgent prescription items were generated for this analysis.';

	return {
		summary,
		expected_improvement_pct: expectedImprovementPct,
		recommended_repetitions_per_week: recommendedReps,
		items,
	};
};

export const QUESTION_BENCHMARKS = QUESTION_TIME_BENCHMARKS;
