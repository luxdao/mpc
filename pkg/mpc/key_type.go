package mpc

type KeyType string

const (
	KeyTypeSecp256k1 KeyType = "secp256k1"
	KeyTypeEd25519   KeyType = "ed25519"
	KeyTypeSR25519   KeyType = "sr25519"
	KeyTypeCorona    KeyType = "corona"
	KeyTypePulsar    KeyType = "pulsar"
	KeyTypeMagnetar  KeyType = "magnetar"
)
