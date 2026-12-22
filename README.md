# password-generator
This is a customizable password generator written in Go, that creates strong and unique passwords based on a wordlist. <br> 
The generator combines three random words from the wordlist, capitalizes, maps, and inserts symbols defined in values.


#### For example, the following values:
```yaml
MIN_PASSWORD_LENGTH: 15
MAX_PASSWORD_LENGTH: 32
BETWEEN_SYMBOLS: "!@#$%"
INSIDE_SYMBOLS: "*()_+" 
```
#### would generate:
![example](docs/example.png)

## Usage
Can be run locally as a docker image or deployed in Kubernetes ([how to](https://github.com/ta1ss/password-generator/tree/main/helm)). 


1. The default wordlist is the EFF large wordlist (7776 words), bundled at `src/backend/wordlists/wordlist.txt`. You can replace it or set `WORDLIST_PATH` to another local or HTTP(S) wordlist.
   The wordlist is from [EFF's Dice-Generated Passphrases](https://www.eff.org/dice) and is used under the [Creative Commons Attribution 3.0 license](https://creativecommons.org/licenses/by/3.0/us/).
2. Modify configuration in `src/backend/values/values.yaml`
```yaml
MIN_PASSWORD_LENGTH: 15          # minimum length of the password
MAX_PASSWORD_LENGTH: 32          # maximum length of the password
BETWEEN_SYMBOLS: ""              # define symbols for between the words
INSIDE_SYMBOLS: ""               # define symbols for the words
PASSWORD_PER_ROUTINE: 300        # generated passwords per GO routine          
SYMBOL_MAPPING:                  # define which char you want to be swapped     
  key: value                     # value is mapped to key
WORDLIST_PATH: "wordlists/wordlist.txt"  # Path to wordlist

```
3. Build and Run Docker image
```bash
$ docker build -t password-generator . 
$ docker run -p 8080:8080 password-generator
```

## MCP HTTP endpoint

The backend exposes a JSON-RPC MCP endpoint at `http://localhost:8080/mcp`.
It supports MCP protocol version `2025-06-18`. MCP request bodies are limited to 1 MiB.

It provides the `generate_passwords` tool, with an optional `num` argument from 1 to 1000:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "generate_passwords",
    "arguments": {"num": 5}
  }
}
```

For browser clients on a non-loopback origin, configure `MCP_ALLOWED_ORIGINS` as a comma-separated list of exact origins (scheme and host, without a path). The endpoint rejects unconfigured external origins even when the `Origin` matches the request's `Host`.


## Testing

Testing is a complex task. Tests are located in the `k6` folder and run like this:
```bash
k6 run k6/loadtesting.js
```

## Security testing

Security scanning of the source code inside devcontainer:
```bash
trivy fs .
```