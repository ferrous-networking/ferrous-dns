#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::TestDb;

use ferrous_dns_domain::{ClientSubnet, DomainError};
use ipnetwork::IpNetwork;

fn net(cidr: &str) -> IpNetwork {
    ClientSubnet::parse_cidr(cidr).unwrap()
}

const GUEST: i64 = 2;

async fn add_guest_group(db: &TestDb) {
    db.exec(
        "INSERT INTO groups (id, name) VALUES (?, 'Guest')",
        args![GUEST],
    )
    .await;
}

backend_tests! {
    async fn test_create_subnet_success(db: TestDb) {
        add_guest_group(&db).await;
        let repo = db.stores().client_subnet;

        let created = repo
            .create(net("192.168.1.0/24"), 1, Some("Office network".to_string()))
            .await
            .unwrap();

        assert!(created.id.is_some());
        assert_eq!(created.subnet_cidr.as_ref(), "192.168.1.0/24");
        assert_eq!(created.group_id, 1);
        assert_eq!(created.comment.as_deref(), Some("Office network"));
        assert!(created.created_at.is_some());
    }

    async fn test_create_subnet_duplicate(db: TestDb) {
        add_guest_group(&db).await;
        let repo = db.stores().client_subnet;
        repo.create(net("192.168.1.0/24"), 1, None).await.unwrap();

        let result = repo.create(net("192.168.1.0/24"), GUEST, None).await;

        assert!(
            matches!(result, Err(DomainError::SubnetConflict(_))),
            "got {result:?}"
        );
    }

    async fn test_create_subnet_invalid_group(db: TestDb) {
        add_guest_group(&db).await;
        let repo = db.stores().client_subnet;

        let result = repo.create(net("192.168.1.0/24"), 999, None).await;

        assert!(
            matches!(result, Err(DomainError::GroupNotFound(999))),
            "got {result:?}"
        );
    }

    async fn test_get_all_with_various_cidrs(db: TestDb) {
        add_guest_group(&db).await;
        let repo = db.stores().client_subnet;
        let cidrs = [
            ("192.168.1.0/24", 1),
            ("10.0.0.0/8", GUEST),
            ("172.16.0.0/12", 1),
            ("2001:db8::/32", GUEST),
        ];
        for (cidr, group_id) in cidrs {
            repo.create(net(cidr), group_id, None).await.unwrap();
        }

        let mut all: Vec<String> = repo
            .get_all()
            .await
            .unwrap()
            .into_iter()
            .map(|s| s.subnet_cidr.to_string())
            .collect();
        all.sort();

        assert_eq!(
            all,
            vec![
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.1.0/24",
                "2001:db8::/32"
            ]
        );
    }

    async fn test_get_by_id_success(db: TestDb) {
        add_guest_group(&db).await;
        let repo = db.stores().client_subnet;
        let id = repo
            .create(net("192.168.1.0/24"), 1, Some("Test".to_string()))
            .await
            .unwrap()
            .id
            .unwrap();

        let subnet = repo.get_by_id(id).await.unwrap().unwrap();

        assert_eq!(subnet.id, Some(id));
        assert_eq!(subnet.subnet_cidr.as_ref(), "192.168.1.0/24");
        assert_eq!(subnet.comment.as_deref(), Some("Test"));
    }

    async fn test_get_by_id_not_found(db: TestDb) {
        add_guest_group(&db).await;
        let repo = db.stores().client_subnet;

        assert!(repo.get_by_id(999).await.unwrap().is_none());
    }

    async fn test_delete_subnet_success(db: TestDb) {
        add_guest_group(&db).await;
        let repo = db.stores().client_subnet;
        let id = repo
            .create(net("192.168.1.0/24"), 1, None)
            .await
            .unwrap()
            .id
            .unwrap();

        repo.delete(id).await.unwrap();

        assert!(repo.get_by_id(id).await.unwrap().is_none());
    }

    async fn test_delete_subnet_not_found(db: TestDb) {
        add_guest_group(&db).await;
        let repo = db.stores().client_subnet;

        let result = repo.delete(999).await;

        assert!(
            matches!(result, Err(DomainError::SubnetNotFound(_))),
            "got {result:?}"
        );
    }

    async fn test_exists(db: TestDb) {
        add_guest_group(&db).await;
        let repo = db.stores().client_subnet;
        repo.create(net("192.168.1.0/24"), 1, None).await.unwrap();

        assert!(repo.exists(net("192.168.1.0/24")).await.unwrap());
        assert!(!repo.exists(net("192.168.2.0/24")).await.unwrap());
    }

    async fn test_delete_cascades_on_group_deletion(db: TestDb) {
        add_guest_group(&db).await;
        let repo = db.stores().client_subnet;
        repo.create(net("192.168.1.0/24"), GUEST, None)
            .await
            .unwrap();
        repo.create(net("10.0.0.0/8"), 1, None).await.unwrap();

        db.exec("DELETE FROM groups WHERE id = ?", args![GUEST])
            .await;

        let remaining: Vec<String> = repo
            .get_all()
            .await
            .unwrap()
            .into_iter()
            .map(|s| s.subnet_cidr.to_string())
            .collect();
        assert_eq!(remaining, vec!["10.0.0.0/8"]);
    }
}
