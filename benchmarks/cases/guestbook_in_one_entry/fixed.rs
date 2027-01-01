use soroban_sdk::{contract, contractimpl, contracttype, Address, Bytes, Env, Vec};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Notes(Address),
}

#[contract]
pub struct Guestbook;

#[contractimpl]
impl Guestbook {
    pub fn sign(env: Env, author: Address, note: Bytes) {
        author.require_auth();
        assert!(note.len() <= 4_000, "note too long");
        let key = DataKey::Notes(author);
        let mut notes: Vec<Bytes> = env
            .storage()
            .persistent()
            .get(&key)
            .unwrap_or_else(|| Vec::new(&env));
        assert!(notes.len() < 10, "no more notes");
        notes.push_back(note);
        env.storage().persistent().set(&key, &notes);
        env.storage().persistent().extend_ttl(&key, 1_000, 10_000);
    }
}
