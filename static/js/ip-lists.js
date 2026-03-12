/**
 * IP Lists (Victim/Blacklist) Page
 */

let victimEntries = [];
let blacklistEntries = [];

document.addEventListener('DOMContentLoaded', () => {
    loadIpLists();
    setInterval(loadIpLists, 10000);
});

async function loadIpLists() {
    await Promise.all([loadVictims(), loadBlacklist()]);
}

async function loadVictims() {
    try {
        // Thử endpoint mới trước, fallback về endpoint cũ để tương thích
        let data;
        try {
            data = await apiGet('/victim');
        } catch {
            data = await apiGet('/whitelist');
        }
        victimEntries = data.victims || data.whitelist || [];
        updateVictimTable(victimEntries);
        const countEl = document.getElementById('whitelist-count') || document.getElementById('victim-count');
        if (countEl) countEl.textContent = victimEntries.length;
    } catch (err) {
        console.error('Error loading victims:', err);
    }
}

// Giữ hàm cũ để tương thích
async function loadWhitelist() {
    return loadVictims();
}

async function loadBlacklist() {
    try {
        const data = await apiGet('/blacklist');
        blacklistEntries = data.blacklist || [];
        updateBlacklistTable(blacklistEntries);
        document.getElementById('blacklist-count').textContent = blacklistEntries.length;
    } catch (err) {
        console.error('Error loading blacklist:', err);
    }
}

function refreshIpLists() {
    loadIpLists();
    showToast('Lists refreshed', 'success');
}

function updateVictimTable(entries) {
    const tbody = document.getElementById('whitelist-body') || document.getElementById('victim-body');
    if (!tbody) return;

    if (!entries || entries.length === 0) {
        tbody.innerHTML = '<tr><td colspan="4" class="text-center text-muted">No victim entries</td></tr>';
        return;
    }

    const rows = entries
        .sort((a, b) => (b.expires_at || 0) - (a.expires_at || 0))
        .map(item => {
            const expires = item.expires_at ? formatTimestamp(item.expires_at) : 'N/A';
            const ttl = item.ttl_remaining !== undefined ? formatDuration(item.ttl_remaining) : 'N/A';
            return `
            <tr>
                <td><code>${item.ip}</code></td>
                <td>${expires}</td>
                <td>${ttl}</td>
                <td>
                    <button class="btn btn-sm btn-outline-danger" onclick="removeWhitelistIp('${item.ip}')">
                        <i class="bi bi-trash"></i> Remove
                    </button>
                </td>
            </tr>`;
        });

    tbody.innerHTML = rows.join('');
}

// Giữ hàm cũ để tương thích
function updateWhitelistTable(entries) {
    return updateVictimTable(entries);
}

function updateBlacklistTable(entries) {
    const tbody = document.getElementById('blacklist-body');
    if (!tbody) return;

    if (!entries || entries.length === 0) {
        tbody.innerHTML = '<tr><td colspan="3" class="text-center text-muted">No blacklist entries</td></tr>';
        return;
    }

    const rows = entries
        .sort((a, b) => (b.added_at || 0) - (a.added_at || 0))
        .map(item => {
            const added = item.added_at ? formatTimestamp(item.added_at) : 'N/A';
            return `
            <tr>
                <td><code>${item.ip}</code></td>
                <td>${added}</td>
                <td>
                    <button class="btn btn-sm btn-outline-danger" onclick="removeBlacklistIp('${item.ip}')">
                        <i class="bi bi-trash"></i> Remove
                    </button>
                </td>
            </tr>`;
        });

    tbody.innerHTML = rows.join('');
}

async function removeVictimIp(ip) {
    if (!confirm(`Xóa ${ip} khỏi danh sách victim?`)) return;
    try {
        // Thử endpoint mới trước, fallback về endpoint cũ để tương thích
        let result;
        try {
            result = await apiPost('/victim/remove', { ip: ip });
        } catch {
            result = await apiPost('/whitelist/remove', { ip: ip });
        }
        showToast(result.message || `Removed ${ip} from victim list`, 'success');
        loadVictims();
    } catch (err) {
        console.error('Error removing victim IP:', err);
    }
}

// Giữ hàm cũ để tương thích
async function removeWhitelistIp(ip) {
    return removeVictimIp(ip);
}

async function removeBlacklistIp(ip) {
    if (!confirm(`Xóa ${ip} khỏi blacklist?`)) return;
    try {
        const result = await apiPost('/blacklist/remove', { ip: ip });
        showToast(result.message || `Removed ${ip} from blacklist`, 'success');
        loadBlacklist();
    } catch (err) {
        console.error('Error removing blacklist IP:', err);
    }
}

