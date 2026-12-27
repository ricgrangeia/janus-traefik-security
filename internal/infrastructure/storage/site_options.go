package storage

import (
	"strings"

	"github.com/janus-project/janus/domain"
)

var _ domain.SiteOptionsRepository = (*SQLiteRepository)(nil)

// SiteOptions returns the stored options of every site.
func (r *SQLiteRepository) SiteOptions() (domain.SiteOptionsByKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	rows, err := r.db.Query(`SELECT site, login, rate_limit, allowed_ips, trap_path, block_bots FROM site_options`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := domain.SiteOptionsByKey{}
	for rows.Next() {
		var site, login, rate, ips, trap, bots string
		if err := rows.Scan(&site, &login, &rate, &ips, &trap, &bots); err != nil {
			return nil, err
		}
		o := domain.SiteOptions{Login: domain.LoginKind(login), RateLimit: domain.RateLevel(rate), TrapPath: trap}
		if ips != "" {
			o.AllowedIPs = strings.Split(ips, ",")
		}
		if bots != "" {
			for _, k := range strings.Split(bots, ",") {
				o.BlockBots = append(o.BlockBots, domain.AIBotKind(k))
			}
		}
		out[site] = o
	}
	return out, rows.Err()
}

// SaveSiteOptions stores o under every key, or forgets the keys when o is empty.
func (r *SQLiteRepository) SaveSiteOptions(keys []string, o domain.SiteOptions) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	var bots []string
	for _, k := range o.BlockBots {
		bots = append(bots, string(k))
	}
	tx, err := r.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // does nothing after the commit
	for _, key := range keys {
		if _, err := tx.Exec(`DELETE FROM site_options WHERE site = ?`, key); err != nil {
			return err
		}
		if o.IsZero() {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO site_options (site, login, rate_limit, allowed_ips, trap_path, block_bots) VALUES (?, ?, ?, ?, ?, ?)`,
			key, string(o.Login), string(o.RateLimit), strings.Join(o.AllowedIPs, ","), o.TrapPath, strings.Join(bots, ",")); err != nil {
			return err
		}
	}
	return tx.Commit()
}
