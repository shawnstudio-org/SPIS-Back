import { analyzeAttempts, buildPrescription, computePlateauRisk, clamp } from './engine.js';

const PASSWORD_HASH_PREFIX = 'pbkdf2';
const PASSWORD_ITERATIONS = 100000;
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 30;
const PLAN_PRIORITY = { FREE: 1, STANDARD: 2, PREMIUM: 3 };
const DEFAULT_REPORT_STATUS = { entry_status: 'DRAFT', analysis_status: 'PENDING' };
const encoder = new TextEncoder();

const nowUnix = () => Math.floor(Date.now() / 1000);
const nowIso = () => new Date().toISOString();
const todayIso = () => new Date().toISOString().slice(0, 10);

const normalizeToken = (value) =>
	String(value || '')
		.trim()
		.toUpperCase()
		.replace(/[^A-Z0-9]+/g, '_')
		.replace(/^_+|_+$/g, '');

const normalizePlan = (plan) => {
	const token = normalizeToken(plan);
	if (token === 'PREMIUM') return 'PREMIUM';
	if (token === 'STANDARD') return 'STANDARD';
	return 'FREE';
};

const normalizePlanStatus = (status) => {
	const token = normalizeToken(status);
	if (token === 'INACTIVE') return 'INACTIVE';
	return 'ACTIVE';
};

const atLeastPlan = (actualPlan, minPlan) => PLAN_PRIORITY[normalizePlan(actualPlan)] >= PLAN_PRIORITY[normalizePlan(minPlan)];

const parseAllowedOrigins = (env) =>
	String(env.WEB_ORIGIN || '')
		.split(',')
		.map((value) => value.trim())
		.filter(Boolean);

const corsHeaders = (request, env) => {
	const origin = request.headers.get('origin');
	if (!origin) return {};

	const allowList = parseAllowedOrigins(env);
	if (allowList.length === 0) return {};

	if (!allowList.includes(origin)) return {};

	return {
		'access-control-allow-origin': origin,
		vary: 'Origin',
		'access-control-allow-credentials': 'true',
		'access-control-allow-headers': 'authorization,content-type,x-admin-secret',
		'access-control-allow-methods': 'GET,POST,PATCH,DELETE,OPTIONS',
	};
};

const json = (data, status, request, env) =>
	new Response(JSON.stringify(data), {
		status,
		headers: {
			'content-type': 'application/json; charset=utf-8',
			...corsHeaders(request, env),
		},
	});

const noContent = (status, request, env) =>
	new Response(null, {
		status,
		headers: {
			...corsHeaders(request, env),
		},
	});

const badRequest = (message, request, env) => json({ error: message }, 400, request, env);
const unauthorized = (request, env) => json({ error: 'unauthorized' }, 401, request, env);
const forbidden = (message, request, env) => json({ error: message || 'forbidden' }, 403, request, env);
const notFound = (request, env) => json({ error: 'not found' }, 404, request, env);

const parseJsonBody = async (request, env) => {
	try {
		return { ok: true, data: await request.json() };
	} catch {
		return { ok: false, response: badRequest('invalid JSON', request, env) };
	}
};

const toBase64Url = (bytes) => {
	let binary = '';
	for (const byte of bytes) binary += String.fromCharCode(byte);
	return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};

const arrayBufferToBase64 = (arrayBuffer) => {
	const bytes = new Uint8Array(arrayBuffer);
	const chunkSize = 0x8000;
	let binary = '';
	for (let i = 0; i < bytes.length; i += chunkSize) {
		const chunk = bytes.subarray(i, i + chunkSize);
		binary += String.fromCharCode(...chunk);
	}
	return btoa(binary);
};

const fromBase64Url = (value) => {
	const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
	const padding = '='.repeat((4 - (normalized.length % 4)) % 4);
	const binary = atob(normalized + padding);
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
	return bytes;
};

const timingSafeEqual = (a, b) => {
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
	return diff === 0;
};

const derivePbkdf2 = async (password, salt, iterations, outputBytes = 32) => {
	const keyMaterial = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
	const bits = await crypto.subtle.deriveBits(
		{ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
		keyMaterial,
		outputBytes * 8,
	);
	return new Uint8Array(bits);
};

const hashPassword = async (password) => {
	const salt = crypto.getRandomValues(new Uint8Array(16));
	const hash = await derivePbkdf2(password, salt, PASSWORD_ITERATIONS);
	return `${PASSWORD_HASH_PREFIX}$${PASSWORD_ITERATIONS}$${toBase64Url(salt)}$${toBase64Url(hash)}`;
};

const verifyPassword = async (inputPassword, storedPasswordHash) => {
	if (!storedPasswordHash) return { ok: false, upgradedHash: null };

	const parts = String(storedPasswordHash).split('$');
	if (parts.length === 4 && parts[0] === PASSWORD_HASH_PREFIX) {
		const iterations = Number(parts[1]);
		if (!Number.isInteger(iterations) || iterations < 10000) return { ok: false, upgradedHash: null };
		const salt = fromBase64Url(parts[2]);
		const expected = fromBase64Url(parts[3]);
		const derived = await derivePbkdf2(inputPassword, salt, iterations, expected.length);
		return { ok: timingSafeEqual(derived, expected), upgradedHash: null };
	}

	if (storedPasswordHash !== inputPassword) return { ok: false, upgradedHash: null };
	return { ok: true, upgradedHash: await hashPassword(inputPassword) };
};

const hashToken = async (token) => {
	const digest = await crypto.subtle.digest('SHA-256', encoder.encode(token));
	return toBase64Url(new Uint8Array(digest));
};

const createSession = async (env, userId) => {
	const token = toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
	const tokenHash = await hashToken(token);
	const expiresAt = nowUnix() + SESSION_TTL_SECONDS;

	await env.spis_db
		.prepare('INSERT INTO auth_sessions (user_id, token_hash, expires_at) VALUES (?, ?, ?)')
		.bind(userId, tokenHash, expiresAt)
		.run();

	return { token, expires_at: expiresAt };
};

const getSessionFromRequest = async (request, env) => {
	const authHeader = request.headers.get('authorization') || '';
	if (!authHeader.startsWith('Bearer ')) return null;

	const token = authHeader.slice(7).trim();
	if (!token) return null;

	const tokenHash = await hashToken(token);
	return env.spis_db
		.prepare(
			`SELECT s.id AS session_id, s.user_id, s.expires_at, u.email, u.created_at
			 FROM auth_sessions s
			 JOIN users u ON u.id = s.user_id
			 WHERE s.token_hash = ? AND s.expires_at > ?
			 LIMIT 1`,
		)
		.bind(tokenHash, nowUnix())
		.first();
};

const ensureDefaultPlan = async (env, userId) => {
	await env.spis_db
		.prepare(
			`INSERT INTO user_plans (user_id, plan, status, assigned_by, assigned_at)
			 VALUES (?, 'FREE', 'ACTIVE', 'system', ?)`
		)
		.bind(userId, nowIso())
		.run();
};

const getActivePlan = async (env, userId) => {
	const row = await env.spis_db
		.prepare(
			`SELECT plan, status, assigned_at, expires_at
			 FROM user_plans
			 WHERE user_id = ?
			 AND status = 'ACTIVE'
			 AND (expires_at IS NULL OR expires_at > ?)
			 ORDER BY assigned_at DESC
			 LIMIT 1`,
		)
		.bind(userId, nowIso())
		.first();

	return row
		? {
				plan: normalizePlan(row.plan),
				status: row.status,
				assigned_at: row.assigned_at,
				expires_at: row.expires_at,
			}
		: { plan: 'FREE', status: 'ACTIVE', assigned_at: null, expires_at: null };
};

const requireSession = async (request, env) => {
	const session = await getSessionFromRequest(request, env);
	if (!session) return { ok: false, response: unauthorized(request, env) };
	const plan = await getActivePlan(env, session.user_id);
	return { ok: true, session: { ...session, plan: plan.plan } };
};

const requirePlan = async (request, env, session, minPlan, message) => {
	if (atLeastPlan(session.plan, minPlan)) return { ok: true };
	return { ok: false, response: forbidden(message || `requires ${minPlan} plan`, request, env) };
};

const requireAdminSecret = (request, env) => {
	const configured = String(env.ADMIN_SECRET || '');
	if (!configured) return false;
	return request.headers.get('x-admin-secret') === configured;
};

const routeMatch = (pattern, pathname) => {
	const patternParts = pattern.split('/').filter(Boolean);
	const pathParts = pathname.split('/').filter(Boolean);
	if (patternParts.length !== pathParts.length) return null;

	const params = {};
	for (let i = 0; i < patternParts.length; i += 1) {
		const p = patternParts[i];
		const v = pathParts[i];
		if (p.startsWith(':')) {
			params[p.slice(1)] = decodeURIComponent(v);
			continue;
		}
		if (p !== v) return null;
	}
	return params;
};

const parseId = (value) => {
	const id = Number(value);
	if (!Number.isInteger(id) || id <= 0) return null;
	return id;
};

const getStudentOwnedByUser = async (env, studentId, userId) =>
	env.spis_db
		.prepare('SELECT id, user_id, name, grade, created_at FROM students WHERE id = ? AND user_id = ? LIMIT 1')
		.bind(studentId, userId)
		.first();

const getReportOwnedByUser = async (env, reportId, userId) =>
	env.spis_db
		.prepare(
			`SELECT r.*, s.user_id, s.name AS student_name
			 FROM reports r
			 JOIN students s ON s.id = r.student_id
			 WHERE r.id = ? AND s.user_id = ?
			 LIMIT 1`,
		)
		.bind(reportId, userId)
		.first();

const getAnalysisOwnedByUser = async (env, analysisId, userId) =>
	env.spis_db
		.prepare(
			`SELECT a.*
			 FROM analyses a
			 JOIN students s ON s.id = a.student_id
			 WHERE a.id = ? AND s.user_id = ?
			 LIMIT 1`,
		)
		.bind(analysisId, userId)
		.first();

const sanitizeFilename = (filename) => String(filename || 'upload.bin').replace(/[^a-zA-Z0-9._-]+/g, '_');

const hideAdvancedDiagnosticsForFree = (analysis) => ({
	id: analysis.id,
	student_id: analysis.student_id,
	report_id: analysis.report_id,
	generated_at: analysis.generated_at,
	plateau_risk: analysis.plateau_risk,
	error_overview: analysis.error_stats || [],
	skill_map: analysis.skill_stats || [],
});

const hideAdvancedProgressForFree = (snapshotRows) =>
	snapshotRows.map((row) => ({
		snapshot_date: row.snapshot_date,
		error_reduction_pct: row.error_reduction_pct,
		skill_balance_score: row.skill_balance_score,
		study_efficiency_score: row.study_efficiency_score,
		predicted_band_low: null,
		predicted_band_high: null,
		plateau_warning: row.plateau_warning,
	}));

const createWeeklyAdjustment = async (env, studentId, triggerReason = 'MANUAL') => {
	const latestAnalysis = await env.spis_db
		.prepare(
			`SELECT id, plateau_risk, predicted_band_low, predicted_band_high, time_efficiency_index
			 FROM analyses
			 WHERE student_id = ?
			 ORDER BY generated_at DESC
			 LIMIT 1`,
		)
		.bind(studentId)
		.first();

	const latestPrescriptionItems = await env.spis_db
		.prepare(
			`SELECT pi.status, pi.training_goal, pi.frequency_per_week
			 FROM prescription_items pi
			 JOIN prescriptions p ON p.id = pi.prescription_id
			 WHERE p.student_id = ?
			 ORDER BY p.created_at DESC, pi.priority_rank ASC
			 LIMIT 10`,
		)
		.bind(studentId)
		.all();

	const items = latestPrescriptionItems.results || [];
	const doneCount = items.filter((row) => row.status === 'done').length;
	const activeCount = items.filter((row) => row.status === 'in_progress').length;
	const todoCount = items.filter((row) => row.status === 'todo').length;
	const focus = items.slice(0, 3).map((row) => row.training_goal);

	const changes = {
		generated_at: nowIso(),
		plateau_risk: latestAnalysis?.plateau_risk || 'LOW',
		focus_goals: focus,
		workload_adjustment:
			latestAnalysis?.plateau_risk === 'HIGH'
				? 'Increase focused micro-drills by 1 extra session for top 2 weaknesses.'
				: 'Maintain current cadence and reinforce completed goals.',
		completion_summary: { done: doneCount, in_progress: activeCount, todo: todoCount },
		projected_band: latestAnalysis
			? { low: latestAnalysis.predicted_band_low, high: latestAnalysis.predicted_band_high }
			: null,
	};

	const weekStart = new Date();
	const day = weekStart.getUTCDay();
	const diffToMonday = (day + 6) % 7;
	weekStart.setUTCDate(weekStart.getUTCDate() - diffToMonday);
	const weekStartIso = weekStart.toISOString().slice(0, 10);

	const insert = await env.spis_db
		.prepare(
			`INSERT INTO weekly_adjustments (student_id, week_start, trigger_reason, changes_json, created_at)
			 VALUES (?, ?, ?, ?, ?)`,
		)
		.bind(studentId, weekStartIso, triggerReason, JSON.stringify(changes), nowIso())
		.run();

	return {
		id: insert.meta.last_row_id,
		student_id: studentId,
		week_start: weekStartIso,
		trigger_reason: triggerReason,
		changes,
		created_at: nowIso(),
	};
};

const deleteReportDeep = async (env, reportId) => {
	const files = await env.spis_db.prepare('SELECT id, r2_key FROM report_files WHERE report_id = ?').bind(reportId).all();
	if (env.REPORT_FILES && files?.results?.length) {
		for (const row of files.results) {
			if (row.r2_key) {
				await env.REPORT_FILES.delete(row.r2_key);
			}
		}
	}

	await env.spis_db
		.prepare('DELETE FROM report_file_blobs WHERE report_file_id IN (SELECT id FROM report_files WHERE report_id = ?)')
		.bind(reportId)
		.run();
	await env.spis_db.prepare('DELETE FROM report_files WHERE report_id = ?').bind(reportId).run();
	await env.spis_db.prepare('DELETE FROM question_attempts WHERE report_id = ?').bind(reportId).run();
	await env.spis_db.prepare('DELETE FROM report_sections WHERE report_id = ?').bind(reportId).run();
	await env.spis_db.prepare('DELETE FROM analysis_error_stats WHERE analysis_id IN (SELECT id FROM analyses WHERE report_id = ?)').bind(reportId).run();
	await env.spis_db.prepare('DELETE FROM analysis_skill_stats WHERE analysis_id IN (SELECT id FROM analyses WHERE report_id = ?)').bind(reportId).run();
	await env.spis_db.prepare('DELETE FROM progress_snapshots WHERE analysis_id IN (SELECT id FROM analyses WHERE report_id = ?)').bind(reportId).run();
	await env.spis_db.prepare('DELETE FROM prescriptions WHERE analysis_id IN (SELECT id FROM analyses WHERE report_id = ?)').bind(reportId).run();
	await env.spis_db.prepare('DELETE FROM analyses WHERE report_id = ?').bind(reportId).run();
	await env.spis_db.prepare('DELETE FROM reports WHERE id = ?').bind(reportId).run();
};

const handleRegister = async (request, env) => {
	const parsed = await parseJsonBody(request, env);
	if (!parsed.ok) return parsed.response;

	const email = String(parsed.data.email || '').trim().toLowerCase();
	const password = String(parsed.data.password || '');
	if (!email || !password) return badRequest('email and password are required', request, env);
	if (password.length < 8) return badRequest('password must be at least 8 characters', request, env);

	try {
		const passwordHash = await hashPassword(password);
		const inserted = await env.spis_db
			.prepare('INSERT INTO users (email, password_hash) VALUES (?, ?)')
			.bind(email, passwordHash)
			.run();
		const userId = inserted.meta.last_row_id;
		await ensureDefaultPlan(env, userId);
		const session = await createSession(env, userId);

		return json(
			{
				user: { id: userId, email, created_at: nowIso() },
				plan: 'FREE',
				token: session.token,
				expires_at: session.expires_at,
			},
			201,
			request,
			env,
		);
	} catch (error) {
		if (String(error).includes('UNIQUE')) return json({ error: 'email already exists' }, 409, request, env);
		return json({ error: 'create user failed' }, 500, request, env);
	}
};

const handleLogin = async (request, env) => {
	const parsed = await parseJsonBody(request, env);
	if (!parsed.ok) return parsed.response;
	const email = String(parsed.data.email || '').trim().toLowerCase();
	const password = String(parsed.data.password || '');
	if (!email || !password) return badRequest('email and password are required', request, env);

	const user = await env.spis_db
		.prepare('SELECT id, email, password_hash, created_at FROM users WHERE email = ? LIMIT 1')
		.bind(email)
		.first();
	if (!user) return json({ error: 'invalid credentials' }, 401, request, env);

	const verification = await verifyPassword(password, user.password_hash);
	if (!verification.ok) return json({ error: 'invalid credentials' }, 401, request, env);
	if (verification.upgradedHash) {
		await env.spis_db
			.prepare('UPDATE users SET password_hash = ? WHERE id = ?')
			.bind(verification.upgradedHash, user.id)
			.run();
	}

	const plan = await getActivePlan(env, user.id);
	const session = await createSession(env, user.id);
	return json(
		{
			user: { id: user.id, email: user.email, created_at: user.created_at },
			plan: plan.plan,
			token: session.token,
			expires_at: session.expires_at,
		},
		200,
		request,
		env,
	);
};

const handleAuthMe = async (request, env) => {
	const auth = await requireSession(request, env);
	if (!auth.ok) return auth.response;
	return json(
		{
			user: {
				id: auth.session.user_id,
				email: auth.session.email,
				created_at: auth.session.created_at,
			},
			plan: auth.session.plan,
			expires_at: auth.session.expires_at,
		},
		200,
		request,
		env,
	);
};

const handleAuthLogout = async (request, env) => {
	const auth = await requireSession(request, env);
	if (!auth.ok) return auth.response;
	await env.spis_db.prepare('DELETE FROM auth_sessions WHERE id = ?').bind(auth.session.session_id).run();
	return json({ ok: true }, 200, request, env);
};

const handleGetAccountPlan = async (request, env) => {
	const auth = await requireSession(request, env);
	if (!auth.ok) return auth.response;
	const plan = await getActivePlan(env, auth.session.user_id);
	return json(plan, 200, request, env);
};

const handleAdminPatchPlan = async (request, env, params) => {
	if (!requireAdminSecret(request, env)) return forbidden('invalid admin secret', request, env);

	const userId = parseId(params.userId);
	if (!userId) return badRequest('invalid user id', request, env);

	const user = await env.spis_db.prepare('SELECT id FROM users WHERE id = ?').bind(userId).first();
	if (!user) return notFound(request, env);

	const parsed = await parseJsonBody(request, env);
	if (!parsed.ok) return parsed.response;

	const plan = normalizePlan(parsed.data.plan);
	const status = normalizePlanStatus(parsed.data.status);
	const expiresAt = parsed.data.expires_at ? String(parsed.data.expires_at) : null;
	const notes = parsed.data.notes ? String(parsed.data.notes) : null;
	const assignedBy = parsed.data.assigned_by ? String(parsed.data.assigned_by) : 'admin-api';

	if (status === 'ACTIVE') {
		await env.spis_db
			.prepare('UPDATE user_plans SET status = \"INACTIVE\" WHERE user_id = ? AND status = \"ACTIVE\"')
			.bind(userId)
			.run();
	}

	await env.spis_db
		.prepare(
			`INSERT INTO user_plans (user_id, plan, status, assigned_by, assigned_at, expires_at, notes)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		)
		.bind(userId, plan, status, assignedBy, nowIso(), expiresAt, notes)
		.run();

	await env.spis_db
		.prepare(
			`INSERT INTO audit_events (user_id, actor, event_type, payload_json, created_at)
			 VALUES (?, ?, 'PLAN_ASSIGNMENT_CHANGED', ?, ?)`,
		)
		.bind(
			userId,
			assignedBy,
			JSON.stringify({
				plan,
				status,
				expires_at: expiresAt,
				notes,
			}),
			nowIso(),
		)
		.run();

	return json({ user_id: userId, plan, status, expires_at: expiresAt, notes }, 200, request, env);
};

const handleGetStudents = async (request, env, session) => {
	const rows = await env.spis_db
		.prepare('SELECT id, user_id, name, grade, created_at FROM students WHERE user_id = ? ORDER BY id DESC')
		.bind(session.user_id)
		.all();
	return json(rows.results || [], 200, request, env);
};

const handleCreateStudent = async (request, env, session) => {
	const parsed = await parseJsonBody(request, env);
	if (!parsed.ok) return parsed.response;
	const name = String(parsed.data.name || '').trim();
	const grade = parsed.data.grade ? String(parsed.data.grade).trim() : null;
	if (!name) return badRequest('name is required', request, env);

	const inserted = await env.spis_db
		.prepare('INSERT INTO students (user_id, name, grade) VALUES (?, ?, ?)')
		.bind(session.user_id, name, grade)
		.run();
	const student = await env.spis_db
		.prepare('SELECT id, user_id, name, grade, created_at FROM students WHERE id = ?')
		.bind(inserted.meta.last_row_id)
		.first();
	return json(student, 201, request, env);
};

const handleGetStudent = async (request, env, session, params) => {
	const studentId = parseId(params.studentId);
	if (!studentId) return badRequest('invalid student id', request, env);
	const student = await getStudentOwnedByUser(env, studentId, session.user_id);
	if (!student) return notFound(request, env);
	return json(student, 200, request, env);
};

const handlePatchStudent = async (request, env, session, params) => {
	const studentId = parseId(params.studentId);
	if (!studentId) return badRequest('invalid student id', request, env);
	const student = await getStudentOwnedByUser(env, studentId, session.user_id);
	if (!student) return notFound(request, env);

	const parsed = await parseJsonBody(request, env);
	if (!parsed.ok) return parsed.response;

	const name = parsed.data.name ? String(parsed.data.name).trim() : student.name;
	const grade = parsed.data.grade !== undefined ? (parsed.data.grade ? String(parsed.data.grade).trim() : null) : student.grade;

	await env.spis_db
		.prepare('UPDATE students SET name = ?, grade = ? WHERE id = ?')
		.bind(name, grade, studentId)
		.run();

	const updated = await getStudentOwnedByUser(env, studentId, session.user_id);
	return json(updated, 200, request, env);
};

const handleDeleteStudent = async (request, env, session, params) => {
	const studentId = parseId(params.studentId);
	if (!studentId) return badRequest('invalid student id', request, env);
	const student = await getStudentOwnedByUser(env, studentId, session.user_id);
	if (!student) return notFound(request, env);

	const reports = await env.spis_db.prepare('SELECT id FROM reports WHERE student_id = ?').bind(studentId).all();
	for (const report of reports.results || []) {
		await deleteReportDeep(env, report.id);
	}

	await env.spis_db.prepare('DELETE FROM weekly_adjustments WHERE student_id = ?').bind(studentId).run();
	await env.spis_db.prepare('DELETE FROM students WHERE id = ?').bind(studentId).run();

	return noContent(204, request, env);
};

const handleCreateReport = async (request, env, session) => {
	const parsed = await parseJsonBody(request, env);
	if (!parsed.ok) return parsed.response;

	const studentId = parseId(parsed.data.student_id);
	if (!studentId) return badRequest('student_id is required', request, env);
	const student = await getStudentOwnedByUser(env, studentId, session.user_id);
	if (!student) return notFound(request, env);

	const examName = parsed.data.exam_name ? String(parsed.data.exam_name).trim() : null;
	const examDate = parsed.data.exam_date ? String(parsed.data.exam_date) : null;
	const providerName = parsed.data.provider_name ? String(parsed.data.provider_name).trim() : null;
	const examType = parsed.data.exam_type ? String(parsed.data.exam_type).trim() : null;
	const scoreTotal = parsed.data.score_total !== undefined ? Number(parsed.data.score_total) : null;
	const percentile = parsed.data.percentile !== undefined ? Number(parsed.data.percentile) : null;
	const durationMinutes = parsed.data.duration_minutes !== undefined ? Number(parsed.data.duration_minutes) : null;

	const inserted = await env.spis_db
		.prepare(
			`INSERT INTO reports (
				student_id, exam_name, exam_date, provider_name, exam_type,
				score_total, percentile, duration_minutes, entry_status, analysis_status
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		)
		.bind(
			studentId,
			examName,
			examDate,
			providerName,
			examType,
			scoreTotal,
			percentile,
			durationMinutes,
			DEFAULT_REPORT_STATUS.entry_status,
			DEFAULT_REPORT_STATUS.analysis_status,
		)
		.run();

	const report = await getReportOwnedByUser(env, inserted.meta.last_row_id, session.user_id);
	return json(report, 201, request, env);
};

const handleUploadReportFile = async (request, env, session, params) => {
	const reportId = parseId(params.reportId);
	if (!reportId) return badRequest('invalid report id', request, env);
	const report = await getReportOwnedByUser(env, reportId, session.user_id);
	if (!report) return notFound(request, env);

	const form = await request.formData();
	const file = form.get('file');
	if (!file || typeof file.arrayBuffer !== 'function') return badRequest('file is required', request, env);

	const safeName = sanitizeFilename(file.name);
	const objectKey = `user-${session.user_id}/student-${report.student_id}/report-${reportId}/${Date.now()}-${safeName}`;
	const fileBuffer = await file.arrayBuffer();
	let storageKey = objectKey;
	let storageMode = 'R2';
	if (env.REPORT_FILES) {
		await env.REPORT_FILES.put(objectKey, fileBuffer, {
			httpMetadata: { contentType: file.type || 'application/octet-stream' },
		});
	} else {
		storageMode = 'D1_FALLBACK';
		storageKey = `inline://report-file/${reportId}/${safeName}`;
	}

	const inserted = await env.spis_db
		.prepare(
			`INSERT INTO report_files (report_id, r2_key, filename, mime_type, size_bytes, uploaded_at)
			 VALUES (?, ?, ?, ?, ?, ?)`,
		)
		.bind(
			reportId,
			storageKey,
			safeName,
			file.type || 'application/octet-stream',
			file.size || fileBuffer.byteLength,
			nowIso(),
		)
		.run();
	if (!env.REPORT_FILES) {
		const base64Content = arrayBufferToBase64(fileBuffer);
		await env.spis_db
			.prepare('INSERT INTO report_file_blobs (report_file_id, content_base64, created_at) VALUES (?, ?, ?)')
			.bind(inserted.meta.last_row_id, base64Content, nowIso())
			.run();
	}

	const row = await env.spis_db
		.prepare('SELECT id, report_id, r2_key, filename, mime_type, size_bytes, uploaded_at FROM report_files WHERE id = ?')
		.bind(inserted.meta.last_row_id)
		.first();
	return json({ ...row, storage_mode: storageMode }, 201, request, env);
};

const handleManualInput = async (request, env, session, params) => {
	const reportId = parseId(params.reportId);
	if (!reportId) return badRequest('invalid report id', request, env);
	const report = await getReportOwnedByUser(env, reportId, session.user_id);
	if (!report) return notFound(request, env);

	const parsed = await parseJsonBody(request, env);
	if (!parsed.ok) return parsed.response;

	const sections = Array.isArray(parsed.data.sections) ? parsed.data.sections : [];
	const attempts = Array.isArray(parsed.data.attempts) ? parsed.data.attempts : [];
	const writingSummary = parsed.data.writing_summary ? String(parsed.data.writing_summary) : null;

	await env.spis_db.prepare('DELETE FROM report_sections WHERE report_id = ?').bind(reportId).run();
	await env.spis_db.prepare('DELETE FROM question_attempts WHERE report_id = ?').bind(reportId).run();

	for (const section of sections) {
		await env.spis_db
			.prepare(
				`INSERT INTO report_sections (
					report_id, subject, section_name, score_raw, score_total, time_minutes, notes
				) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			)
			.bind(
				reportId,
				section.subject ? String(section.subject) : null,
				section.section_name ? String(section.section_name) : null,
				section.score_raw !== undefined ? Number(section.score_raw) : null,
				section.score_total !== undefined ? Number(section.score_total) : null,
				section.time_minutes !== undefined ? Number(section.time_minutes) : null,
				section.notes ? String(section.notes) : null,
			)
			.run();
	}

	for (const attempt of attempts) {
		await env.spis_db
			.prepare(
				`INSERT INTO question_attempts (
					report_id, question_no, subject, question_type, difficulty,
					is_correct, time_seconds, error_type_id, error_notes
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			)
			.bind(
				reportId,
				attempt.question_no !== undefined ? Number(attempt.question_no) : null,
				attempt.subject ? String(attempt.subject) : null,
				attempt.question_type ? String(attempt.question_type) : null,
				attempt.difficulty !== undefined ? Number(attempt.difficulty) : 3,
				attempt.is_correct ? 1 : 0,
				attempt.time_seconds !== undefined ? Number(attempt.time_seconds) : null,
				attempt.error_type_id !== undefined && attempt.error_type_id !== null ? Number(attempt.error_type_id) : null,
				attempt.error_notes ? String(attempt.error_notes) : null,
			)
			.run();
	}

	await env.spis_db
		.prepare('UPDATE reports SET entry_status = ?, writing_feedback_summary = ? WHERE id = ?')
		.bind('MAPPED', writingSummary, reportId)
		.run();

	return json({ ok: true, sections: sections.length, attempts: attempts.length }, 200, request, env);
};

const handleGetStudentReports = async (request, env, session, params) => {
	const studentId = parseId(params.studentId);
	if (!studentId) return badRequest('invalid student id', request, env);
	const student = await getStudentOwnedByUser(env, studentId, session.user_id);
	if (!student) return notFound(request, env);

	const reports = await env.spis_db
		.prepare(
			`SELECT id, student_id, exam_name, exam_date, provider_name, exam_type,
			 score_total, percentile, duration_minutes, entry_status, analysis_status, completed_at, created_at
			 FROM reports
			 WHERE student_id = ?
			 ORDER BY created_at DESC`,
		)
		.bind(studentId)
		.all();
	return json(reports.results || [], 200, request, env);
};

const handleGetReport = async (request, env, session, params) => {
	const reportId = parseId(params.reportId);
	if (!reportId) return badRequest('invalid report id', request, env);
	const report = await getReportOwnedByUser(env, reportId, session.user_id);
	if (!report) return notFound(request, env);

	const [files, sections, attempts] = await Promise.all([
		env.spis_db
			.prepare('SELECT id, report_id, r2_key, filename, mime_type, size_bytes, uploaded_at FROM report_files WHERE report_id = ? ORDER BY uploaded_at DESC')
			.bind(reportId)
			.all(),
		env.spis_db
			.prepare('SELECT id, report_id, subject, section_name, score_raw, score_total, time_minutes, notes FROM report_sections WHERE report_id = ? ORDER BY id ASC')
			.bind(reportId)
			.all(),
		env.spis_db
			.prepare('SELECT id, report_id, question_no, subject, question_type, difficulty, is_correct, time_seconds, error_type_id, error_notes FROM question_attempts WHERE report_id = ? ORDER BY question_no ASC, id ASC')
			.bind(reportId)
			.all(),
	]);

	return json(
		{
			...report,
			files: files.results || [],
			sections: sections.results || [],
			attempts: attempts.results || [],
		},
		200,
		request,
		env,
	);
};

const handleCompleteReport = async (request, env, session, params) => {
	const reportId = parseId(params.reportId);
	if (!reportId) return badRequest('invalid report id', request, env);
	const report = await getReportOwnedByUser(env, reportId, session.user_id);
	if (!report) return notFound(request, env);

	await env.spis_db
		.prepare('UPDATE reports SET entry_status = ?, completed_at = ? WHERE id = ?')
		.bind('COMPLETED', nowIso(), reportId)
		.run();

	return json({ ok: true, report_id: reportId, entry_status: 'COMPLETED' }, 200, request, env);
};

const handleGetTaxonomy = async (request, env) => {
	const url = new URL(request.url);
	const subject = url.searchParams.get('subject');
	const moduleName = url.searchParams.get('module');

	let sql =
		'SELECT id, subject, module, error_code, label, description, default_weight, active FROM error_taxonomy WHERE active = 1';
	const binds = [];
	if (subject) {
		sql += ' AND subject = ?';
		binds.push(subject);
	}
	if (moduleName) {
		sql += ' AND module = ?';
		binds.push(moduleName);
	}
	sql += ' ORDER BY subject ASC, module ASC, id ASC';

	let statement = env.spis_db.prepare(sql);
	for (const bind of binds) statement = statement.bind(bind);
	const rows = await statement.all();
	return json(rows.results || [], 200, request, env);
};

const handlePatchQuestionError = async (request, env, session, params) => {
	const reportId = parseId(params.reportId);
	const attemptId = parseId(params.attemptId);
	if (!reportId || !attemptId) return badRequest('invalid id', request, env);

	const report = await getReportOwnedByUser(env, reportId, session.user_id);
	if (!report) return notFound(request, env);

	const parsed = await parseJsonBody(request, env);
	if (!parsed.ok) return parsed.response;
	const errorTypeId =
		parsed.data.error_type_id !== undefined && parsed.data.error_type_id !== null
			? Number(parsed.data.error_type_id)
			: null;
	const errorNotes = parsed.data.error_notes ? String(parsed.data.error_notes) : null;

	if (errorTypeId) {
		const taxonomy = await env.spis_db.prepare('SELECT id FROM error_taxonomy WHERE id = ?').bind(errorTypeId).first();
		if (!taxonomy) return badRequest('invalid error_type_id', request, env);
	}

	const updated = await env.spis_db
		.prepare('UPDATE question_attempts SET error_type_id = ?, error_notes = ? WHERE id = ? AND report_id = ?')
		.bind(errorTypeId, errorNotes, attemptId, reportId)
		.run();
	if (!updated.meta.changes) return notFound(request, env);

	const row = await env.spis_db
		.prepare('SELECT id, report_id, question_no, error_type_id, error_notes FROM question_attempts WHERE id = ?')
		.bind(attemptId)
		.first();
	return json(row, 200, request, env);
};

const handleAnalyzeReport = async (request, env, session, params) => {
	const reportId = parseId(params.reportId);
	if (!reportId) return badRequest('invalid report id', request, env);
	const report = await getReportOwnedByUser(env, reportId, session.user_id);
	if (!report) return notFound(request, env);

	const [attemptRows, taxonomyRows, previousSnapshots] = await Promise.all([
		env.spis_db
			.prepare('SELECT * FROM question_attempts WHERE report_id = ? ORDER BY id ASC')
			.bind(reportId)
			.all(),
		env.spis_db
			.prepare('SELECT * FROM error_taxonomy WHERE active = 1')
			.all(),
		env.spis_db
			.prepare('SELECT snapshot_date, error_reduction_pct, study_efficiency_score, weighted_error_total FROM progress_snapshots WHERE student_id = ? ORDER BY snapshot_date DESC LIMIT 3')
			.bind(report.student_id)
			.all(),
	]);

	const attemptList = attemptRows.results || [];
	if (attemptList.length === 0) return badRequest('report has no question attempts for analysis', request, env);

	const taxonomyById = new Map((taxonomyRows.results || []).map((row) => [row.id, row]));
	const analysis = analyzeAttempts({
		attempts: attemptList,
		taxonomyById,
		previousSnapshots: previousSnapshots.results || [],
	});

	const inserted = await env.spis_db
		.prepare(
			`INSERT INTO analyses (
				student_id, report_id, engine_version, generated_at,
				cognitive_load_indicator, time_efficiency_index, plateau_risk,
				predicted_band_low, predicted_band_high
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		)
		.bind(
			report.student_id,
			reportId,
			'rules-v1',
			nowIso(),
			analysis.cognitive_load_indicator,
			analysis.time_efficiency_index,
			analysis.plateau_risk,
			analysis.predicted_band_low,
			analysis.predicted_band_high,
		)
		.run();
	const analysisId = inserted.meta.last_row_id;

	for (const row of analysis.errorStats) {
		await env.spis_db
			.prepare(
				`INSERT INTO analysis_error_stats (
					analysis_id, error_type_id, error_count, weighted_score, dominance_ratio, urgency_level
				) VALUES (?, ?, ?, ?, ?, ?)`,
			)
			.bind(analysisId, row.error_type_id || null, row.error_count, row.weighted_score, row.dominance_ratio, row.urgency_level)
			.run();
	}

	for (const row of analysis.skillStats) {
		await env.spis_db
			.prepare(
				`INSERT INTO analysis_skill_stats (
					analysis_id, skill_code, skill_ratio, urgency_level
				) VALUES (?, ?, ?, ?)`,
			)
			.bind(analysisId, row.skill_code, row.skill_ratio, row.urgency_level)
			.run();
	}

	const snapshotInsert = await env.spis_db
		.prepare(
			`INSERT INTO progress_snapshots (
				student_id, analysis_id, snapshot_date, error_reduction_pct,
				skill_balance_score, study_efficiency_score,
				predicted_band_low, predicted_band_high, plateau_warning, weighted_error_total
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		)
		.bind(
			report.student_id,
			analysisId,
			todayIso(),
			analysis.error_reduction_pct,
			analysis.skill_balance_score,
			analysis.study_efficiency_score,
			analysis.predicted_band_low,
			analysis.predicted_band_high,
			analysis.plateau_risk,
			analysis.weighted_error_total,
		)
		.run();

	const latestThreeSnapshots = await env.spis_db
		.prepare(
			`SELECT snapshot_date, error_reduction_pct, study_efficiency_score
			 FROM progress_snapshots
			 WHERE student_id = ?
			 ORDER BY snapshot_date DESC, id DESC
			 LIMIT 3`,
		)
		.bind(report.student_id)
		.all();

	const recalculatedPlateauRisk = computePlateauRisk(latestThreeSnapshots.results || []);
	await env.spis_db
		.prepare('UPDATE analyses SET plateau_risk = ? WHERE id = ?')
		.bind(recalculatedPlateauRisk, analysisId)
		.run();
	await env.spis_db
		.prepare('UPDATE progress_snapshots SET plateau_warning = ? WHERE id = ?')
		.bind(recalculatedPlateauRisk, snapshotInsert.meta.last_row_id)
		.run();
	await env.spis_db
		.prepare('UPDATE reports SET analysis_status = ? WHERE id = ?')
		.bind('DONE', reportId)
		.run();

	const payload = {
		id: analysisId,
		student_id: report.student_id,
		report_id: reportId,
		generated_at: nowIso(),
		cognitive_load_indicator: analysis.cognitive_load_indicator,
		time_efficiency_index: analysis.time_efficiency_index,
		plateau_risk: recalculatedPlateauRisk,
		predicted_band_low: analysis.predicted_band_low,
		predicted_band_high: analysis.predicted_band_high,
		error_stats: analysis.errorStats,
		skill_stats: analysis.skillStats,
	};

	return json(session.plan === 'FREE' ? hideAdvancedDiagnosticsForFree(payload) : payload, 201, request, env);
};

const loadAnalysisWithStats = async (env, analysisId) => {
	const [analysis, errorStats, skillStats] = await Promise.all([
		env.spis_db.prepare('SELECT * FROM analyses WHERE id = ?').bind(analysisId).first(),
		env.spis_db
			.prepare(
				`SELECT aes.id, aes.analysis_id, aes.error_type_id, aes.error_count, aes.weighted_score,
				 aes.dominance_ratio, aes.urgency_level,
				 et.error_code, et.label, et.subject, et.module
				 FROM analysis_error_stats aes
				 LEFT JOIN error_taxonomy et ON et.id = aes.error_type_id
				 WHERE aes.analysis_id = ?
				 ORDER BY aes.weighted_score DESC`,
			)
			.bind(analysisId)
			.all(),
		env.spis_db
			.prepare(
				`SELECT id, analysis_id, skill_code, skill_ratio, urgency_level
				 FROM analysis_skill_stats
				 WHERE analysis_id = ?
				 ORDER BY skill_ratio DESC`,
			)
			.bind(analysisId)
			.all(),
	]);

	if (!analysis) return null;
	return {
		...analysis,
		error_stats: errorStats.results || [],
		skill_stats: skillStats.results || [],
	};
};

const handleGetAnalysis = async (request, env, session, params) => {
	const analysisId = parseId(params.analysisId);
	if (!analysisId) return badRequest('invalid analysis id', request, env);

	const owned = await getAnalysisOwnedByUser(env, analysisId, session.user_id);
	if (!owned) return notFound(request, env);

	const analysis = await loadAnalysisWithStats(env, analysisId);
	if (!analysis) return notFound(request, env);
	return json(session.plan === 'FREE' ? hideAdvancedDiagnosticsForFree(analysis) : analysis, 200, request, env);
};

const handleLatestDiagnostics = async (request, env, session, params) => {
	const studentId = parseId(params.studentId);
	if (!studentId) return badRequest('invalid student id', request, env);
	const student = await getStudentOwnedByUser(env, studentId, session.user_id);
	if (!student) return notFound(request, env);

	const latest = await env.spis_db
		.prepare('SELECT id FROM analyses WHERE student_id = ? ORDER BY generated_at DESC LIMIT 1')
		.bind(studentId)
		.first();
	if (!latest) return json({ message: 'no analysis yet' }, 200, request, env);

	const analysis = await loadAnalysisWithStats(env, latest.id);
	return json(session.plan === 'FREE' ? hideAdvancedDiagnosticsForFree(analysis) : analysis, 200, request, env);
};

const handleCreatePrescription = async (request, env, session, params) => {
	const analysisId = parseId(params.analysisId);
	if (!analysisId) return badRequest('invalid analysis id', request, env);

	const owned = await getAnalysisOwnedByUser(env, analysisId, session.user_id);
	if (!owned) return notFound(request, env);
	const analysis = await loadAnalysisWithStats(env, analysisId);
	if (!analysis) return notFound(request, env);

	const built = buildPrescription({ analysisErrorStats: analysis.error_stats, plan: session.plan });
	const inserted = await env.spis_db
		.prepare(
			`INSERT INTO prescriptions (
				analysis_id, student_id, summary, expected_improvement_pct,
				recommended_repetitions_per_week, created_at
			) VALUES (?, ?, ?, ?, ?, ?)`,
		)
		.bind(
			analysisId,
			analysis.student_id,
			built.summary,
			built.expected_improvement_pct,
			built.recommended_repetitions_per_week,
			nowIso(),
		)
		.run();
	const prescriptionId = inserted.meta.last_row_id;

	for (const item of built.items) {
		await env.spis_db
			.prepare(
				`INSERT INTO prescription_items (
					prescription_id, priority_rank, drill_type, training_goal, instructions,
					target_metric, target_value, frequency_per_week, estimated_minutes,
					status, error_type_id, error_code
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			)
			.bind(
				prescriptionId,
				item.priority_rank,
				item.drill_type,
				item.training_goal,
				item.instructions,
				item.target_metric,
				item.target_value,
				item.frequency_per_week,
				item.estimated_minutes,
				item.status,
				item.error_type_id || null,
				item.error_code || null,
			)
			.run();
	}

	const rows = await env.spis_db
		.prepare(
			`SELECT id, prescription_id, priority_rank, drill_type, training_goal, instructions,
			 target_metric, target_value, frequency_per_week, estimated_minutes,
			 status, error_type_id, error_code
			 FROM prescription_items
			 WHERE prescription_id = ?
			 ORDER BY priority_rank ASC`,
		)
		.bind(prescriptionId)
		.all();

	return json(
		{
			id: prescriptionId,
			analysis_id: analysisId,
			student_id: analysis.student_id,
			summary: built.summary,
			expected_improvement_pct: built.expected_improvement_pct,
			recommended_repetitions_per_week: built.recommended_repetitions_per_week,
			items: rows.results || [],
		},
		201,
		request,
		env,
	);
};

const handleLatestPrescription = async (request, env, session, params) => {
	const studentId = parseId(params.studentId);
	if (!studentId) return badRequest('invalid student id', request, env);
	const student = await getStudentOwnedByUser(env, studentId, session.user_id);
	if (!student) return notFound(request, env);

	const latest = await env.spis_db
		.prepare('SELECT * FROM prescriptions WHERE student_id = ? ORDER BY created_at DESC LIMIT 1')
		.bind(studentId)
		.first();
	if (!latest) return json({ message: 'no prescription yet' }, 200, request, env);

	const rows = await env.spis_db
		.prepare(
			`SELECT id, prescription_id, priority_rank, drill_type, training_goal, instructions,
			 target_metric, target_value, frequency_per_week, estimated_minutes, status,
			 error_type_id, error_code
			 FROM prescription_items
			 WHERE prescription_id = ?
			 ORDER BY priority_rank ASC`,
		)
		.bind(latest.id)
		.all();

	const items = rows.results || [];
	const visibleItems = session.plan === 'FREE' ? items.slice(0, 3) : items;
	return json({ ...latest, items: visibleItems }, 200, request, env);
};

const handlePatchPrescriptionItem = async (request, env, session, params) => {
	const itemId = parseId(params.itemId);
	if (!itemId) return badRequest('invalid item id', request, env);
	const parsed = await parseJsonBody(request, env);
	if (!parsed.ok) return parsed.response;

	const status = String(parsed.data.status || '').trim();
	if (!['todo', 'in_progress', 'done'].includes(status)) {
		return badRequest('status must be one of todo, in_progress, done', request, env);
	}

	const row = await env.spis_db
		.prepare(
			`SELECT pi.id, p.student_id
			 FROM prescription_items pi
			 JOIN prescriptions p ON p.id = pi.prescription_id
			 JOIN students s ON s.id = p.student_id
			 WHERE pi.id = ? AND s.user_id = ?
			 LIMIT 1`,
		)
		.bind(itemId, session.user_id)
		.first();
	if (!row) return notFound(request, env);

	await env.spis_db
		.prepare('UPDATE prescription_items SET status = ?, updated_at = ? WHERE id = ?')
		.bind(status, nowIso(), itemId)
		.run();
	const updated = await env.spis_db
		.prepare(
			`SELECT id, prescription_id, priority_rank, drill_type, training_goal, instructions,
			 target_metric, target_value, frequency_per_week, estimated_minutes, status
			 FROM prescription_items
			 WHERE id = ?`,
		)
		.bind(itemId)
		.first();
	return json(updated, 200, request, env);
};

const parseRangeWeeks = (request) => {
	const url = new URL(request.url);
	const range = url.searchParams.get('range');
	if (!range) return 12;
	const weeks = Number(String(range).toLowerCase().replace('w', ''));
	if (!Number.isFinite(weeks) || weeks <= 0) return 12;
	return clamp(Math.round(weeks), 1, 104);
};

const handleGetProgress = async (request, env, session, params) => {
	const studentId = parseId(params.studentId);
	if (!studentId) return badRequest('invalid student id', request, env);
	const student = await getStudentOwnedByUser(env, studentId, session.user_id);
	if (!student) return notFound(request, env);

	const weeks = parseRangeWeeks(request);
	const start = new Date();
	start.setUTCDate(start.getUTCDate() - weeks * 7);
	const startDate = start.toISOString().slice(0, 10);

	const rows = await env.spis_db
		.prepare(
			`SELECT id, student_id, analysis_id, snapshot_date, error_reduction_pct,
			 skill_balance_score, study_efficiency_score, predicted_band_low,
			 predicted_band_high, plateau_warning
			 FROM progress_snapshots
			 WHERE student_id = ? AND snapshot_date >= ?
			 ORDER BY snapshot_date ASC, id ASC`,
		)
		.bind(studentId, startDate)
		.all();

	const snapshots = rows.results || [];
	const payloadSnapshots = session.plan === 'FREE' ? hideAdvancedProgressForFree(snapshots) : snapshots;
	const latest = payloadSnapshots[payloadSnapshots.length - 1] || null;

	return json(
		{
			student_id: studentId,
			range_weeks: weeks,
			snapshots: payloadSnapshots,
			latest,
		},
		200,
		request,
		env,
	);
};

const handleGetAlerts = async (request, env, session, params) => {
	const studentId = parseId(params.studentId);
	if (!studentId) return badRequest('invalid student id', request, env);
	const student = await getStudentOwnedByUser(env, studentId, session.user_id);
	if (!student) return notFound(request, env);

	const latestAnalysis = await env.spis_db
		.prepare('SELECT id, plateau_risk, generated_at, predicted_band_low, predicted_band_high FROM analyses WHERE student_id = ? ORDER BY generated_at DESC LIMIT 1')
		.bind(studentId)
		.first();

	const urgent = latestAnalysis
		? await env.spis_db
				.prepare(
					`SELECT aes.error_count, aes.weighted_score, aes.urgency_level, et.label, et.error_code
					 FROM analysis_error_stats aes
					 LEFT JOIN error_taxonomy et ON et.id = aes.error_type_id
					 WHERE aes.analysis_id = ?
					 ORDER BY aes.weighted_score DESC
					 LIMIT 5`,
				)
				.bind(latestAnalysis.id)
				.all()
		: { results: [] };

	const latestAdjustment = await env.spis_db
		.prepare('SELECT id, week_start, trigger_reason, changes_json, created_at FROM weekly_adjustments WHERE student_id = ? ORDER BY created_at DESC LIMIT 1')
		.bind(studentId)
		.first();

	const payload = {
		student_id: studentId,
		plateau_risk: latestAnalysis?.plateau_risk || 'LOW',
		urgent_errors: urgent.results || [],
		latest_adjustment: latestAdjustment
			? {
					...latestAdjustment,
					changes: latestAdjustment.changes_json ? JSON.parse(latestAdjustment.changes_json) : null,
				}
			: null,
	};

	if (session.plan === 'PREMIUM' && latestAnalysis) {
		payload.strategy = {
			quarterly_roadmap_note:
				latestAnalysis.plateau_risk === 'HIGH'
					? 'Prioritize high-dominance errors for 4 weeks, then rebalance with timed mixed sets.'
					: 'Maintain current plan and progressively increase complexity every second week.',
			mock_readiness_index: Number(clamp((latestAnalysis.predicted_band_low + latestAnalysis.predicted_band_high) / 2, 0, 100).toFixed(2)),
			parent_strategy_consultation:
				'Weekly 20-minute review: verify completion consistency, error trend direction, and time-efficiency drift.',
		};
	}

	return json(payload, 200, request, env);
};

const handleWeeklyAdjustment = async (request, env, session, params) => {
	const studentId = parseId(params.studentId);
	if (!studentId) return badRequest('invalid student id', request, env);
	const student = await getStudentOwnedByUser(env, studentId, session.user_id);
	if (!student) return notFound(request, env);

	const planCheck = await requirePlan(request, env, session, 'STANDARD', 'weekly adjustment requires STANDARD or PREMIUM plan');
	if (!planCheck.ok) return planCheck.response;

	const adjustment = await createWeeklyAdjustment(env, studentId, 'MANUAL');
	return json(adjustment, 201, request, env);
};

const handleGetStrategy = async (request, env, session, params) => {
	const studentId = parseId(params.studentId);
	if (!studentId) return badRequest('invalid student id', request, env);
	const student = await getStudentOwnedByUser(env, studentId, session.user_id);
	if (!student) return notFound(request, env);

	const planCheck = await requirePlan(request, env, session, 'PREMIUM', 'strategy module requires PREMIUM plan');
	if (!planCheck.ok) return planCheck.response;

	const latestAnalysis = await env.spis_db
		.prepare('SELECT plateau_risk, predicted_band_low, predicted_band_high, generated_at FROM analyses WHERE student_id = ? ORDER BY generated_at DESC LIMIT 1')
		.bind(studentId)
		.first();

	const readinessIndex = latestAnalysis
		? Number(clamp((latestAnalysis.predicted_band_low + latestAnalysis.predicted_band_high) / 2, 0, 100).toFixed(2))
		: 0;

	return json(
		{
			student_id: studentId,
			quarterly_roadmap_note:
				latestAnalysis?.plateau_risk === 'HIGH'
					? 'Roadmap Q1: concentrate on top 2 urgent errors, reduce overload, then expand mixed timed sets in Q2.'
					: 'Roadmap Q1: sustain balanced improvement and progressively raise complexity every 2 weeks.',
			mock_readiness_index: readinessIndex,
			parent_strategy_consultation:
				'Hold a weekly 20-minute strategy check: completion discipline, error shift, and confidence under timed conditions.',
			generated_at: nowIso(),
		},
		200,
		request,
		env,
	);
};

const cleanupExpiredSessions = async (env) => {
	await env.spis_db.prepare('DELETE FROM auth_sessions WHERE expires_at <= ?').bind(nowUnix()).run();
};

const runWeeklyCronAdjustments = async (env) => {
	const rows = await env.spis_db
		.prepare(
			`SELECT DISTINCT s.id AS student_id, s.user_id
			 FROM students s
			 JOIN reports r ON r.student_id = s.id
			 WHERE r.created_at >= ?`,
		)
		.bind(new Date(Date.now() - 14 * 86400 * 1000).toISOString())
		.all();

	for (const row of rows.results || []) {
		const plan = await getActivePlan(env, row.user_id);
		if (!atLeastPlan(plan.plan, 'STANDARD')) continue;
		await createWeeklyAdjustment(env, row.student_id, 'CRON_WEEKLY');
	}
};

const maybeHandleOptions = (request, env) => {
	if (request.method !== 'OPTIONS') return null;
	return noContent(204, request, env);
};

const routeRequest = async (request, env) => {
	const url = new URL(request.url);
	const { pathname } = url;

	if (request.method === 'GET' && pathname === '/health') {
		return json({ ok: true, service: 'spis-api', timestamp: nowIso() }, 200, request, env);
	}

	if (request.method === 'GET' && pathname === '/') {
		return json(
			{
				service: 'spis-api',
				description: 'Selective Performance Intelligence System API',
				version: 'v1',
			},
			200,
			request,
			env,
		);
	}

	if (request.method === 'POST' && pathname === '/auth/register') return handleRegister(request, env);
	if (request.method === 'POST' && pathname === '/auth/login') return handleLogin(request, env);
	if (request.method === 'GET' && pathname === '/taxonomy') return handleGetTaxonomy(request, env);

	const auth = await requireSession(request, env);
	if (!auth.ok) return auth.response;

	if (request.method === 'GET' && pathname === '/auth/me') return handleAuthMe(request, env);
	if (request.method === 'POST' && pathname === '/auth/logout') return handleAuthLogout(request, env);
	if (request.method === 'GET' && pathname === '/account/plan') return handleGetAccountPlan(request, env);

	let params;

	params = routeMatch('/admin/users/:userId/plan', pathname);
	if (params && request.method === 'PATCH') return handleAdminPatchPlan(request, env, params);

	if (request.method === 'GET' && pathname === '/students') return handleGetStudents(request, env, auth.session);
	if (request.method === 'POST' && pathname === '/students') return handleCreateStudent(request, env, auth.session);

	params = routeMatch('/students/:studentId', pathname);
	if (params && request.method === 'GET') return handleGetStudent(request, env, auth.session, params);
	if (params && request.method === 'PATCH') return handlePatchStudent(request, env, auth.session, params);
	if (params && request.method === 'DELETE') return handleDeleteStudent(request, env, auth.session, params);

	if (request.method === 'POST' && pathname === '/reports') return handleCreateReport(request, env, auth.session);
	params = routeMatch('/reports/:reportId/file', pathname);
	if (params && request.method === 'POST') return handleUploadReportFile(request, env, auth.session, params);
	params = routeMatch('/reports/:reportId/manual-input', pathname);
	if (params && request.method === 'PATCH') return handleManualInput(request, env, auth.session, params);
	params = routeMatch('/students/:studentId/reports', pathname);
	if (params && request.method === 'GET') return handleGetStudentReports(request, env, auth.session, params);
	params = routeMatch('/reports/:reportId', pathname);
	if (params && request.method === 'GET') return handleGetReport(request, env, auth.session, params);
	params = routeMatch('/reports/:reportId/complete', pathname);
	if (params && request.method === 'POST') return handleCompleteReport(request, env, auth.session, params);
	params = routeMatch('/reports/:reportId/questions/:attemptId/error', pathname);
	if (params && request.method === 'PATCH') return handlePatchQuestionError(request, env, auth.session, params);

	params = routeMatch('/reports/:reportId/analyze', pathname);
	if (params && request.method === 'POST') return handleAnalyzeReport(request, env, auth.session, params);
	params = routeMatch('/analyses/:analysisId', pathname);
	if (params && request.method === 'GET') return handleGetAnalysis(request, env, auth.session, params);
	params = routeMatch('/students/:studentId/diagnostics/latest', pathname);
	if (params && request.method === 'GET') return handleLatestDiagnostics(request, env, auth.session, params);

	params = routeMatch('/analyses/:analysisId/prescribe', pathname);
	if (params && request.method === 'POST') return handleCreatePrescription(request, env, auth.session, params);
	params = routeMatch('/students/:studentId/prescriptions/latest', pathname);
	if (params && request.method === 'GET') return handleLatestPrescription(request, env, auth.session, params);
	params = routeMatch('/prescription-items/:itemId', pathname);
	if (params && request.method === 'PATCH') return handlePatchPrescriptionItem(request, env, auth.session, params);

	params = routeMatch('/students/:studentId/progress', pathname);
	if (params && request.method === 'GET') return handleGetProgress(request, env, auth.session, params);
	params = routeMatch('/students/:studentId/alerts/latest', pathname);
	if (params && request.method === 'GET') return handleGetAlerts(request, env, auth.session, params);
	params = routeMatch('/students/:studentId/weekly-adjustment', pathname);
	if (params && request.method === 'POST') return handleWeeklyAdjustment(request, env, auth.session, params);
	params = routeMatch('/students/:studentId/strategy', pathname);
	if (params && request.method === 'GET') return handleGetStrategy(request, env, auth.session, params);

	return notFound(request, env);
};

export default {
	async fetch(request, env) {
		const preflight = maybeHandleOptions(request, env);
		if (preflight) return preflight;

		try {
			return await routeRequest(request, env);
		} catch (error) {
			console.error('Unhandled API error', error);
			return json({ error: 'internal server error' }, 500, request, env);
		}
	},
	async scheduled(event, env) {
		try {
			if (event.cron === '0 3 * * *') {
				await cleanupExpiredSessions(env);
				return;
			}
			if (event.cron === '0 4 * * 1') {
				await runWeeklyCronAdjustments(env);
			}
		} catch (error) {
			console.error('Scheduled job failure', error);
		}
	},
};
