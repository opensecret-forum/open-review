// Public review copy of the backend.
// Sensitive endpoints, internal hostnames, and operational identifiers are
// intentionally removed or anonymized for external review.
//Copyright 2026 @Open Secret Project, All rights reserved. This Backend isn't for open source purpose.
//DO NOT DISTRIBUTE OR USE THIS CODE WITHOUT PERMISSION FROM THE AUTHOR.
//Note that API endpoints/ functions may not be up to dated with the main backend.
//But we tried our best to make it as updated as possible.

// --- Helper Functions ---
async function hashData(text, salt = "") {
	const msgBuffer = new TextEncoder().encode(text + salt);
	const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
	const hashArray = Array.from(new Uint8Array(hashBuffer));
	return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

async function getSession(request, env) {
	const cookieHeader = request.headers.get('Cookie');
	if (!cookieHeader) return null;
	const match = cookieHeader.match(/OS_SESSION=([^;]+)/);
	if (!match) return null;
	return await env.KV.get(`SESSION:${match[1]}`);
}

// Public review copy: the email delivery flow keeps the same control flow,
// but all service identifiers are anonymized.
async function sendOTPviaResend(env, toEmail, otpCode) {
	const resendApiKey = env.RESEND_API_KEY;
	if (!resendApiKey) {
		console.warn('[WARNING] RESEND_API_KEY is not set. Falling back to console log.');
		console.log(`[DEV OTP] To: ${toEmail} | Code: ${otpCode}`);
		return true;
	}

	const fromEmail = env.FROM_EMAIL || '**** **** <noreply@***.***>';

	const htmlBody = `
		<div style="font-family: monospace; padding: 20px; background-color: #f4ede4; color: #2d2a26; border: 4px solid #2d2a26;">
			<h2 style="margin-top: 0; background-color: #8da382; color: #fff; padding: 10px; display: inline-block; border: 2px solid #2d2a26;">[ AUTH_SYSTEM ]</h2>
			<p>你正在嘗試登入匿名平台。</p>
			<p>你的單次驗證碼 (OTP) 為：</p>
			<h1 style="letter-spacing: 5px; font-size: 32px; background-color: #fff; border: 2px solid #2d2a26; padding: 10px; text-align: center;">${otpCode}</h1>
			<p style="font-size: 12px; color: #666; margin-top: 20px;">* 此驗證碼將於 5 分鐘後失效。<br>* 系統不會在公開版代碼中展示任何可識別資訊。</p>
			<p>如果你並沒有索取驗證碼，請不用理會。</p>
		</div>
	`;

	try {
		const response = await fetch('https://api.resend.com/emails', {
			method: 'POST',
			headers: {
				'Authorization': `Bearer ${resendApiKey}`,
				'Content-Type': 'application/json'
			},
			body: JSON.stringify({
				from: fromEmail,
				to: toEmail,
				subject: 'Anonymous login verification code',
				html: htmlBody
			})
		});

		if (!response.ok) {
			const errBody = await response.text();
			console.error(`Resend API Error: ${response.status} - ${errBody}`);
			return false;
		}
		return true;
	} catch (error) {
		console.error('Fetch Error when calling Resend:', error);
		return false;
	}
}

export default {
	async fetch(request, env, ctx) {
		const url = new URL(request.url);
		const path = url.pathname;
		const method = request.method;

		if (!path.startsWith('/api/')) {
			return env.ASSETS ? env.ASSETS.fetch(request) : new Response('Not Found', { status: 404 });
		}

		try {
			// Authentication (OTP / session) - synced from main backend
			if (path === '/api/auth/otp' && method === 'POST') {
				const { sid } = await request.json();
				if (!sid || !/^\d{4,6}$/.test(sid)) return new Response('Invalid SID Format', { status: 400 });
				const email = `s${sid}@***.***`;

				const rateLimitKey = `RL_OTP:${email}`;
				const isRateLimited = await env.KV.get(rateLimitKey);
				if (isRateLimited) return new Response('Please wait 60 seconds before requesting again.', { status: 429 });

				const otp = Math.floor(100000 + Math.random() * 900000).toString();
				await env.KV.put(`OTP:${email}`, otp, { expirationTtl: 300 });
				await env.KV.put(rateLimitKey, '1', { expirationTtl: 60 });

				const sent = await sendOTPviaResend(env, email, otp);
				if (!sent) {
					await env.KV.delete(`OTP:${email}`);
					await env.KV.delete(rateLimitKey);
					return new Response('Failed to send email.', { status: 500 });
				}

				return new Response(JSON.stringify({ success: true, message: 'OTP Sent' }), { headers: { 'Content-Type': 'application/json' } });
			}

			if (path === '/api/auth/verify' && method === 'POST') {
				const { sid, otp } = await request.json();
				const email = `s${sid}@***.***`;
				const storedOtp = await env.KV.get(`OTP:${email}`);
				if (!storedOtp || storedOtp !== otp) return new Response('Invalid or Expired OTP', { status: 401 });
				await env.KV.delete(`OTP:${email}`);

				const salt = env.HASH_SALT || 'PUBLIC_REVIEW_SALT';
				const hashId = await hashData(email, salt);
				await env.DB.prepare('INSERT OR IGNORE INTO users (hash_id) VALUES (?)').bind(hashId).run();

				const user = await env.DB.prepare('SELECT ban_status, agreed_tac, username FROM users WHERE hash_id = ?').bind(hashId).first();
				if (user && user.ban_status === 'HARD_BANNED') return new Response('Banned', { status: 403 });

				const sessionToken = crypto.randomUUID();
				await env.KV.put(`SESSION:${sessionToken}`, hashId, { expirationTtl: 604800 });

				return new Response(JSON.stringify({ success: true, needsTAC: user ? !user.agreed_tac : true, needsSetup: user ? !user.username : true, mask: hashId.substring(0,8) }), {
					headers: { 'Set-Cookie': `OS_SESSION=${sessionToken}; HttpOnly; Secure; Path=/; Max-Age=604800; SameSite=Strict`, 'Content-Type': 'application/json' }
				});
			}

			if (path === '/api/auth/password' && method === 'POST') {
				const { username, password } = await request.json();
				const salt = env.HASH_SALT || 'PUBLIC_REVIEW_SALT';
				const hashedPwd = await hashData(password, salt);
				const user = await env.DB.prepare('SELECT hash_id, ban_status, agreed_tac FROM users WHERE username = ? AND password_hash = ?').bind(username, hashedPwd).first();
				if (!user) return new Response('Invalid Credentials', { status: 401 });
				if (user.ban_status === 'HARD_BANNED') return new Response('Banned', { status: 403 });
				const sessionToken = crypto.randomUUID();
				await env.KV.put(`SESSION:${sessionToken}`, user.hash_id, { expirationTtl: 604800 });
				return new Response(JSON.stringify({ success: true, needsTAC: !user.agreed_tac, mask: user.hash_id.substring(0,8) }), { headers: { 'Set-Cookie': `OS_SESSION=${sessionToken}; HttpOnly; Secure; Path=/; Max-Age=604800; SameSite=Strict`, 'Content-Type': 'application/json' } });
			}

			if (path === '/api/auth/setup' && method === 'POST') {
				const hashId = await getSession(request, env);
				if (!hashId) return new Response('Unauthorized', { status: 401 });
				const { username, password } = await request.json();
				if (!username || !password || username.length < 3 || password.length < 6) return new Response('Invalid Username or Password', { status: 400 });
				const existingUser = await env.DB.prepare('SELECT hash_id FROM users WHERE username = ?').bind(username).first();
				if (existingUser && existingUser.hash_id !== hashId) return new Response('Username is already taken', { status: 409 });
				const salt = env.HASH_SALT || 'PUBLIC_REVIEW_SALT';
				const hashedPwd = await hashData(password, salt);
				await env.DB.prepare('UPDATE users SET username = ?, password_hash = ? WHERE hash_id = ?').bind(username, hashedPwd, hashId).run();
				return new Response(JSON.stringify({ success: true }), { headers: { 'Content-Type': 'application/json' } });
			}

			if (path === '/api/auth/tac' && method === 'POST') {
				const hashId = await getSession(request, env);
				if (!hashId) return new Response('Unauthorized', { status: 401 });
				await env.DB.prepare('UPDATE users SET agreed_tac = 1 WHERE hash_id = ?').bind(hashId).run();
				return new Response(JSON.stringify({ success: true }), { headers: { 'Content-Type': 'application/json' } });
			}

			if (path === '/api/me' && method === 'GET') {
				const hashId = await getSession(request, env);
				if (!hashId) return new Response(JSON.stringify({ loggedIn: false }), { headers: { 'Content-Type': 'application/json' } });
				return new Response(JSON.stringify({ loggedIn: true, mask: hashId.substring(0,8) }), { headers: { 'Content-Type': 'application/json' } });
			}

			// Notifications (basic public-safe implementations)
			if (path === '/api/notifications/unread-count' && method === 'GET') {
				const hashId = await getSession(request, env);
				if (!hashId) return new Response(JSON.stringify({ unread: 0 }), { headers: { 'Content-Type': 'application/json' } });
				const row = await env.DB.prepare('SELECT COUNT(*) as c FROM notifications WHERE recipient_hash = ? AND is_read = 0').bind(hashId).first();
				return new Response(JSON.stringify({ unread: row?.c || 0 }), { headers: { 'Content-Type': 'application/json' } });
			}

			if (path === '/api/notifications' && method === 'GET') {
				const hashId = await getSession(request, env);
				if (!hashId) return new Response('Unauthorized', { status: 401 });
				const { results } = await env.DB.prepare('SELECT id, title, body, created_at, is_read, data FROM notifications WHERE recipient_hash = ? ORDER BY created_at DESC LIMIT 50').bind(hashId).all();
				return new Response(JSON.stringify({ notifications: results || [] }), { headers: { 'Content-Type': 'application/json' } });
			}

			if (path === '/api/notifications/read' && method === 'POST') {
				const hashId = await getSession(request, env);
				if (!hashId) return new Response('Unauthorized', { status: 401 });
				const { ids } = await request.json();
				if (!Array.isArray(ids)) return new Response('Invalid request', { status: 400 });
				for (const id of ids) {
					await env.DB.prepare('UPDATE notifications SET is_read = 1 WHERE id = ? AND recipient_hash = ?').bind(id, hashId).run();
				}
				return new Response(JSON.stringify({ success: true }), { headers: { 'Content-Type': 'application/json' } });
			}

			if (path === '/api/user/fcm' && method === 'POST') {
				const hashId = await getSession(request, env);
				if (!hashId) return new Response('Unauthorized', { status: 401 });
				const { token } = await request.json();
				if (!token) return new Response('Invalid token', { status: 400 });
				await env.DB.prepare('INSERT OR REPLACE INTO fcm_tokens (hash_id, token) VALUES (?, ?)').bind(hashId, token).run();
				return new Response(JSON.stringify({ success: true }), { headers: { 'Content-Type': 'application/json' } });
			}

			if (path === '/api/posts' && method === 'GET') {
				const urlParams = new URL(request.url).searchParams;
				const page = parseInt(urlParams.get('page') || '1');
				const limit = 10;
				const offset = (page - 1) * limit;
				const hashId = await getSession(request, env);

				let feedData = await env.KV.get(`FEED_CACHE_${page}`, 'json');
				if (!feedData) {
					const { results } = await env.DB.prepare("SELECT * FROM posts WHERE status = 'ACTIVE' ORDER BY created_at DESC LIMIT ? OFFSET ?").bind(limit, offset).all();
					if (results.length > 0) {
						const placeholders = results.map(() => '?').join(',');
						const postIds = results.map(p => p.id);
						const commentsRes = await env.DB.prepare(`SELECT * FROM comments WHERE status = 'ACTIVE' AND post_id IN (${placeholders}) ORDER BY created_at ASC`).bind(...postIds).all();
						feedData = results.map(post => { const postComments = commentsRes.results.filter(c => c.post_id === post.id); return { ...post, comments: postComments }; });
					} else { feedData = []; }
					ctx.waitUntil(env.KV.put(`FEED_CACHE_${page}`, JSON.stringify(feedData), { expirationTtl: 15 }));
				}

				const safeFeed = feedData.map(post => {
					const isOP = hashId === post.author_hash;
					const canView = post.is_public || !!hashId;
					const isBurned = post.is_burnable && (Date.now() - new Date(post.created_at).getTime() > 86400000);
					if (isBurned) return null;
					return {
						id: post.id,
						mask: post.author_hash.substring(0,8),
						isOP,
						content: canView ? post.content : null,
						image_url: canView ? post.image_url : null,
						tags: post.tags,
						is_public: post.is_public,
						is_burnable: post.is_burnable,
						upvotes: post.upvotes,
						downvotes: post.downvotes,
						created_at: post.created_at,
						comments: post.comments.map(c => ({ id: c.id, parent_id: c.parent_id, mask: c.author_hash.substring(0,8), isOP: c.author_hash === post.author_hash, isSelf: c.author_hash === hashId, content: canView ? c.content : null, upvotes: c.upvotes, downvotes: c.downvotes, created_at: c.created_at }))
					};
				}).filter(Boolean);

				return new Response(JSON.stringify({ posts: safeFeed, hasMore: feedData.length === limit }), { headers: { 'Content-Type': 'application/json' } });
			}

			if (path === '/api/posts' && method === 'POST') {
				const hashId = await getSession(request, env);
				if (!hashId) return new Response('Unauthorized', { status: 401 });
				const { content, image_url, tags, is_public, is_burnable } = await request.json();
				await env.DB.prepare('INSERT INTO posts (author_hash, content, image_url, tags, is_public, is_burnable) VALUES (?, ?, ?, ?, ?, ?)').bind(hashId, content, image_url || null, tags, is_public, is_burnable).run();
				ctx.waitUntil(env.KV.delete('FEED_CACHE_1'));
				return new Response(JSON.stringify({ success: true }), { headers: { 'Content-Type': 'application/json' } });
			}

			if (path.startsWith('/api/posts/') && method === 'DELETE') {
				const hashId = await getSession(request, env);
				if (!hashId) return new Response('Unauthorized', { status: 401 });
				const postId = path.split('/').pop();
				await env.DB.prepare("UPDATE posts SET status = 'DELETED' WHERE id = ? AND author_hash = ?").bind(postId, hashId).run();
				ctx.waitUntil(env.KV.delete('FEED_CACHE_1'));
				return new Response(JSON.stringify({ success: true }), { headers: { 'Content-Type': 'application/json' } });
			}

			if (path === '/api/comments' && method === 'POST') {
				const hashId = await getSession(request, env);
				if (!hashId) return new Response('Unauthorized', { status: 401 });
				const { post_id, parent_id, content } = await request.json();
				await env.DB.prepare('INSERT INTO comments (post_id, parent_id, author_hash, content) VALUES (?, ?, ?, ?)').bind(post_id, parent_id || null, hashId, content).run();
				ctx.waitUntil(env.KV.delete('FEED_CACHE_1'));
				return new Response(JSON.stringify({ success: true }), { headers: { 'Content-Type': 'application/json' } });
			}

			if (path === '/api/action' && method === 'POST') {
				const hashId = await getSession(request, env);
				if (!hashId) return new Response('Unauthorized', { status: 401 });
				const { target_type, target_id, action, reason } = await request.json();
				try {
					await env.DB.prepare('INSERT INTO user_actions (author_hash, target_type, target_id, action_type, reason) VALUES (?, ?, ?, ?, ?)').bind(hashId, target_type, target_id, action, reason || null).run();
					const table = target_type === 'POST' ? 'posts' : 'comments';
					const col = action === 'UPVOTE' ? 'upvotes' : (action === 'DOWNVOTE' ? 'downvotes' : 'report_count');
					await env.DB.prepare(`UPDATE ${table} SET ${col} = ${col} + 1 WHERE id = ?`).bind(target_id).run();
					ctx.waitUntil(env.KV.delete('FEED_CACHE_1'));
					return new Response(JSON.stringify({ success: true }), { headers: { 'Content-Type': 'application/json' } });
				} catch (e) {
					return new Response('Already voted', { status: 400 });
				}
			}

			// Account / Profile endpoints (public-safe)
			if (path === '/api/account/backup-email' && method === 'GET') {
				const hashId = await getSession(request, env);
				if (!hashId) return new Response('Unauthorized', { status: 401 });
				const row = await env.DB.prepare('SELECT backup_email FROM users WHERE hash_id = ?').bind(hashId).first();
				return new Response(JSON.stringify({ backup_email: row?.backup_email || null }), { headers: { 'Content-Type': 'application/json' } });
			}

			if (path === '/api/account/backup-email' && method === 'POST') {
				const hashId = await getSession(request, env);
				if (!hashId) return new Response('Unauthorized', { status: 401 });
				const { email } = await request.json();
				await env.DB.prepare('UPDATE users SET backup_email = ? WHERE hash_id = ?').bind(email || null, hashId).run();
				return new Response(JSON.stringify({ success: true }), { headers: { 'Content-Type': 'application/json' } });
			}

			if (path === '/api/account/username' && method === 'POST') {
				const hashId = await getSession(request, env);
				if (!hashId) return new Response('Unauthorized', { status: 401 });
				const { username } = await request.json();
				if (!username) return new Response('Invalid', { status: 400 });
				const existing = await env.DB.prepare('SELECT hash_id FROM users WHERE username = ?').bind(username).first();
				if (existing && existing.hash_id !== hashId) return new Response('Taken', { status: 409 });
				await env.DB.prepare('UPDATE users SET username = ?, username_set_at = CURRENT_TIMESTAMP WHERE hash_id = ?').bind(username, hashId).run();
				return new Response(JSON.stringify({ success: true }), { headers: { 'Content-Type': 'application/json' } });
			}

			if (path === '/api/profile/display-badge' && method === 'POST') {
				const hashId = await getSession(request, env);
				if (!hashId) return new Response('Unauthorized', { status: 401 });
				const { badge_id } = await request.json();
				await env.DB.prepare('UPDATE users SET display_badge_id = ? WHERE hash_id = ?').bind(badge_id || null, hashId).run();
				return new Response(JSON.stringify({ success: true }), { headers: { 'Content-Type': 'application/json' } });
			}

			if (path === '/api/profile/owned-badges' && method === 'GET') {
				const hashId = await getSession(request, env);
				if (!hashId) return new Response('Unauthorized', { status: 401 });
				const { results } = await env.DB.prepare('SELECT b.* FROM badges b JOIN user_badges ub ON ub.badge_id = b.id WHERE ub.user_hash = ?').bind(hashId).all();
				return new Response(JSON.stringify({ badges: results || [] }), { headers: { 'Content-Type': 'application/json' } });
			}

			// Public badges
			if (path === '/api/badges' && method === 'GET') {
				const { results } = await env.DB.prepare('SELECT * FROM badges WHERE is_public = 1 ORDER BY id ASC').all();
				return new Response(JSON.stringify({ badges: results || [] }), { headers: { 'Content-Type': 'application/json' } });
			}

			if (path.startsWith('/api/users/') && path.endsWith('/badges') && method === 'GET') {
				const userId = path.split('/')[3];
				const { results } = await env.DB.prepare('SELECT b.* FROM badges b JOIN user_badges ub ON ub.badge_id = b.id WHERE ub.user_hash = ?').bind(userId).all();
				return new Response(JSON.stringify({ badges: results || [] }), { headers: { 'Content-Type': 'application/json' } });
			}

			// Profile lists
			if (path === '/api/my-posts' && method === 'GET') {
				const hashId = await getSession(request, env);
				if (!hashId) return new Response(JSON.stringify({ posts: [] }), { headers: { 'Content-Type': 'application/json' } });
				const { results } = await env.DB.prepare('SELECT * FROM posts WHERE author_hash = ? AND status = \"ACTIVE\" ORDER BY created_at DESC LIMIT 50').bind(hashId).all();
				return new Response(JSON.stringify({ posts: results || [] }), { headers: { 'Content-Type': 'application/json' } });
			}

			if (path === '/api/my-comments' && method === 'GET') {
				const hashId = await getSession(request, env);
				if (!hashId) return new Response(JSON.stringify({ comments: [] }), { headers: { 'Content-Type': 'application/json' } });
				const { results } = await env.DB.prepare('SELECT * FROM comments WHERE author_hash = ? AND status = \"ACTIVE\" ORDER BY created_at DESC LIMIT 50').bind(hashId).all();
				return new Response(JSON.stringify({ comments: results || [] }), { headers: { 'Content-Type': 'application/json' } });
			}

			return new Response('Not Found', { status: 404 });
		} catch (err) {
			return new Response(err.message, { status: 500 });
		}
	}
};
