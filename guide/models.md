# Models

Which model reads the articles, answers the questions and embeds the evidence, and the
providers that serve them, cloud or local.  They are set on the **settings** page, under
*manage* in the sidebar, which only the admins see.

## The tasks

Three tasks use a model, each its own or none:

| Task | What it does | Without a model |
|---|---|---|
| reading articles | the [article watch](threats.md#article-watch) and [research](threats.md#research) | the articles wait, pending, until one is set |
| answering questions | [ask](threats.md#asking-about-the-threats) | a question is answered with its evidence alone |
| embeddings | [search by meaning](threats.md#search-by-meaning), and grouping a story's articles | search by meaning is off |

**What each task uses** gives each task a provider, a model and its options: the reasoning
effort and the context for reading, the context for answering, the revision for embeddings.
The model's field offers what the provider serves.  **save** applies the change at once,
without a restart, and **none** turns the task off.

**add a fallback** puts a row under reading or answering, for another provider's model, or
the same provider's, to ask when the task's own refuses for now, fails or cannot be reached:
a free model on OpenRouter that turns requests away, say, with a local Ollama after it.  The
rows are asked in order, up to five, and the first that answers is taken; a fallback reads
with the task's effort and context.  **remove** takes a row away, and **save** keeps the
rows as they stand.  A model that answers wrongly is not a reason to ask the next, and
embeddings fall back on nothing: another model's vectors would not compare with those the
index holds.  An article read by a fallback names it as the model that read it.

## Providers

A provider is a server that runs models, reached directly, through no proxy.  **add a provider** opens a dialog with presets:

- **Ollama**, on this machine or your network, nothing leaving them.  `gpt-oss:20b` reads an
  article in about forty seconds on a recent laptop, after `ollama pull gpt-oss:20b`.  In a
  container the address has to reach the host's server: `http://host.docker.internal:11434`
  with Docker Desktop.  On Linux that name exists once a compose override gives the service
  `extra_hosts: ["host.docker.internal:host-gateway"]`, and Ollama has to listen beyond its
  loopback (`OLLAMA_HOST=0.0.0.0`) for the container to reach it.  Or run Ollama beside the
  server, from the compose file's `ollama` profile (see [Running](running.md#a-model-server-beside-it)):
  its address is then `http://ollama:11434`.  A GPU machine's Ollama can be kept private behind a tunnel, whose
  local end is then the address.  The same Ollama serves embeddings, such as
  `nomic-embed-text`, at its `/v1`.  A task through an Ollama shows **unload after**: the
  model is unloaded, its memory freed, once that long has passed without a request, such
  as `10m`.  Empty, Ollama's default holds, five minutes.
- **Anthropic**, Claude through the Anthropic API.  Without a key, the server reads
  `ANTHROPIC_API_KEY` from its environment, for Anthropic's own address only: a gateway
  given as the address needs its key given too.  It serves no embedding model.
- **OpenAI**, **OpenRouter**, or any **OpenAI-compatible** server, such as vLLM, llama.cpp's
  llama-server or LM Studio: the address is the API up to `/v1`, and the model the name the
  server knows it by.  Such a server fixes its context when it starts; the task's context
  should match it, since it is where a long article is cut.

  On OpenRouter, a model is served by one upstream provider or several, and a free one's
  may refuse with `429 Too Many Requests` while another answers.  Once a task has its model,
  its options list the upstream providers OpenRouter has for it, each with how many requests
  it served in the last half hour: tick those to send the requests to, first ticked first,
  and **only these** to send them to no other.  None ticked, OpenRouter chooses.  A model
  only one provider serves, as many free ones are, has nothing to choose between.  Another
  server, LM Studio, vLLM or llama-server, has no upstream providers, and lists none.

Reading articles and answering questions show **at once**: how many calls the task's model
answers at the same time, 1 unless set.  A server that runs several requests together, such
as vLLM, llama-server started with `--parallel`, LM Studio with parallel requests on,
Ollama with `OLLAMA_NUM_PARALLEL`, or a cloud API, reads that many articles at once; one
that answers a single request at a time only queues the others, so leave it at 1.  The rate
a minute on the article watch still spaces the requests out.

A fallback has its own context, **at once** and, on an Ollama, **unload after**, and its own
effort for reading: a fallback is usually another server, with another context and another
number of requests it takes at once.  Left empty, each is the task's.  An LM Studio with an
8k context reading one article at a time may fall back on a cloud model with a long context
that reads eight: the articles the first refuses go on to the second, eight at most at once,
while the first still takes one.

**test** asks the provider which models it serves, which shows that it answers and that its
key is taken.  A provider some task uses, or falls back on, cannot be removed until the task
is given another.

Every change is in the audit log, kind `models`, with who made it.  A provider's address
makes the server call that host, a private one included, which is why only an admin may add
one.

## API keys and the secret key

An API key is encrypted before it is kept, under a secret key the server holds and the
database does not, so a copy of the database alone gives no key away.  Once saved, a key is
never shown again: the settings show its last four characters and where it comes from.

Make the secret key once, and keep it apart from the database:

```sh
openssl rand -base64 32 > /etc/saarbar/secret.key && chmod 600 /etc/saarbar/secret.key
```

```yaml
secrets:
  key_file: /etc/saarbar/secret.key      # or SAARBAR_SECRET_KEY in the environment
```

In the container, `/etc/saarbar` is `deploy/config` on the host, and the server runs as the
user 10001, who has to be able to read the file.  On Linux:

```sh
openssl rand -base64 32 > deploy/config/secret.key
sudo chown 10001 deploy/config/secret.key && sudo chmod 600 deploy/config/secret.key
```

`docker-compose.yml` passes neither `SAARBAR_SECRET_KEY` nor a provider's key such as
`ANTHROPIC_API_KEY` to the container: give the key as a file, as above, or pass the variable
in a compose override.

Then restart the server.  Without a secret key, a provider that needs no key, such as
Ollama, works as it is, and saving a key is refused with the command above.  Losing the
secret key loses the API keys kept with it, not the providers: their tasks stop, the
settings page says why, and each key is given again.

The same secret key seals the deploy keys, tokens and passwords of the
[repositories added by hand](access.md#repositories-on-any-git-host).  Losing it fails their
checks until each is given a new key or its credentials again.

## From config.yaml

A server started with models in its configuration (`articles.extractor`, `embeddings`)
turns them into providers and tasks the first time it starts: the
extractor's model reads the articles and answers the questions, as it did.  A key the
configuration gives is encrypted when the server has a secret key, and is otherwise read
from the configuration, which the provider says.  From then on the settings page is where
models change.  Where the configuration later names another model, the log and the settings
page say so, and the settings apply.

## Through the API

```sh
SAARBAR_URL=http://localhost:8080                       # the server's address
auth="Authorization: Bearer $SAARBAR_TOKEN"             # a personal token, or the main one
curl -H "$auth" -X POST -d '{"name": "Local", "kind": "ollama", "url": "http://localhost:11434"}' $SAARBAR_URL/v1/settings/providers
curl -H "$auth" $SAARBAR_URL/v1/settings/providers/1/models
curl -H "$auth" -X PUT -d '{"provider": 1, "model": "gpt-oss:20b", "options": {"context": 32768}}' $SAARBAR_URL/v1/settings/tasks/read_articles
curl -H "$auth" -X PUT -d '{"provider": 2, "model": "openai/gpt-oss-20b:free", "fallbacks": [{"provider": 1, "model": "gpt-oss:20b"}]}' $SAARBAR_URL/v1/settings/tasks/answer_questions
curl -H "$auth" $SAARBAR_URL/v1/settings/models
```

The tasks are `read_articles`, `answer_questions` and `embeddings`.  The kinds are `openai`,
`ollama` and `anthropic`.  `PATCH /v1/settings/providers/{id}` changes a provider: a key left
out stays, and an empty one is removed.  `PUT /v1/settings/tasks/{task}` replaces the models
the task falls back on with its `fallbacks`, so a request without them leaves it with none.
