package collect

// credentialLocation is a folder in a user profile where Windows keeps
// secrets, and how to count what is in it.
type credentialLocation struct {
	Kind     string // credentials, vault or dpapi-keys
	Relative string // below the profile folder
}

// credentialLocations are what credential-locations reports per profile.
// Credential Manager and the vault hold saved secrets; the DPAPI master keys
// in Protect exist for every profile that has logged on, so they say nothing
// about saved secrets, but their folder is still worth checking for access.
var credentialLocations = []credentialLocation{
	{"credentials", `AppData\Local\Microsoft\Credentials`},
	{"credentials", `AppData\Roaming\Microsoft\Credentials`},
	{"vault", `AppData\Local\Microsoft\Vault`},
	{"dpapi-keys", `AppData\Roaming\Microsoft\Protect`},
}
