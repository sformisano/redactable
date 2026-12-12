#[derive(serde::Serialize, redactable::Sensitive)]
pub struct Node<T: redactable::Redactable>(pub T);
