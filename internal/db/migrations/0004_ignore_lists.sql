-- Networks whose addresses are dropped from every data-source record before
-- they are stored or matched (Docker bridges, Kubernetes pod networks, …).
CREATE TABLE ignored_networks (
    network     cidr PRIMARY KEY,
    description text NOT NULL DEFAULT '',
    created_by  text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Single dashboard "needs attention" entries a user chose to ignore.
-- item_key identifies the entry within its check (asset id, address, …).
CREATE TABLE dismissed_issues (
    code       text NOT NULL,
    item_key   text NOT NULL,
    label      text NOT NULL DEFAULT '',
    created_by text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (code, item_key)
);
