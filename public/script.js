/**
 * Fetch and display comments
 * VULNERABILITY: This function renders raw HTML from the server without sanitization (Stored XSS).
 */
async function loadComments() {
    const container = document.getElementById('comments-container');
    try {
        const response = await fetch('/comments-data');
        const comments = await response.json();
        
        if (comments.length === 0) {
            container.innerHTML = '<p style="text-align: center; color: var(--text-secondary);">No comments yet. Be the first!</p>';
            return;
        }

        container.innerHTML = comments.map(c => `
            <div class="comment-item">
                <div class="comment-author">${c.author}</div>
                <div class="comment-content">${c.content}</div> <!-- UNSAFE: Raw HTML Injection -->
                <div style="font-size: 0.7rem; color: var(--text-secondary); margin-top: 0.5rem;">${new Date(c.timestamp).toLocaleString()}</div>
            </div>
        `).join('');
    } catch (err) {
        container.innerHTML = '<p style="color: var(--error);">Failed to load comments.</p>';
        console.error(err);
    }
}

/**
 * Fetch and display profile data
 * VULNERABILITY: IDOR & SQL Injection
 */
async function loadProfile(id) {
    const container = document.getElementById('profile-content');
    try {
        const response = await fetch(`/profile-data?id=${id}`);
        const user = await response.json();
        
        if (user.error) {
            container.innerHTML = `<p style="color: var(--error);">${user.error}</p>`;
            return;
        }

        container.innerHTML = `
            <div class="profile-info">
                <div class="profile-row">
                    <span class="profile-label">User ID</span>
                    <span class="profile-value">${user.id}</span>
                </div>
                <div class="profile-row">
                    <span class="profile-label">Username</span>
                    <span class="profile-value">${user.username}</span>
                </div>
                <div class="profile-row">
                    <span class="profile-label">Email</span>
                    <span class="profile-value">${user.email}</span>
                </div>
            </div>
            <p style="margin-top: 2rem; font-size: 0.8rem; color: var(--text-secondary);">
                <em>Note: You can try changing the 'id' parameter in the URL to explore other profiles.</em>
            </p>
        `;
    } catch (err) {
        container.innerHTML = '<p style="color: var(--error);">Error fetching profile.</p>';
        console.error(err);
    }
}
