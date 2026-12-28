# MongoDB collection conventions

All identifiers use BSON ObjectIDs unless an external/public identifier is explicitly required. Slugs are unique for public-facing entities.

| Collection | Intended core fields |
| --- | --- |
| users | email, username, password_hash, role_ids, status, created_at |
| roles | name, permissions, created_at |
| permissions | key, description |
| author_profiles | user_id, display_name, username, bio, affiliation |
| articles | slug, title, excerpt, body, author_ids, category_id, tag_ids, status, published_at |
| article_versions | article_id, version, content, created_by, created_at |
| research_papers | slug, title, abstract, authors, status, published_at |
| categories | slug, name, description |
| tags | slug, name |
| submissions | article_id, author_id, status, submitted_at |
| reviewers | user_id, expertise, status |
| review_assignments | submission_id, reviewer_id, status, due_at |
| reviews | assignment_id, recommendation, content, submitted_at |
| editorial_decisions | submission_id, editor_id, decision, note |
| comments | target_type, target_id, author_id, body, status |
| bookmarks | user_id, target_type, target_id |
| notifications | user_id, type, payload, read_at |
| media | storage_key, url, mime_type, uploaded_by |
| newsletters | email, status, subscribed_at |
| events | title, starts_at, location, status |
| contact_messages | name, email, subject, message, status |
| audit_logs | actor_id, action, target_type, target_id, metadata |
| sessions | user_id, token_hash, expires_at |
| site_settings | key, value, updated_at |
| static_pages | slug, title, body, status |
