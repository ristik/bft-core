# Aggregator shard: second copy, backup and restore

This is about [aggregator-go](https://github.com/ristik/aggregator-go) with BFT on and MongoDB, one unsharded shard, the in-memory SMT backend and high availability off, as in `deploy/testnet`. The RocksDB SMT backend, high availability, sharding and the Rust aggregator are not covered.

## What has to survive

MongoDB holds the only copy of the shard's leaves. The root chain keeps the certified root hash, not the leaves. If a certified leaf is lost, the shard cannot continue.

**Never continue from an older state that lacks leaves.** A token state whose leaf is missing looks unspent, so it could be spent a second time. The aggregator refuses to continue in that case. Do not work around the refusal, do not edit block records to silence it, and do not give the shard a new identity or an empty database.

## How many members

**For real operation run three MongoDB members, each on its own host and disk.** Every certified leaf is then on at least two of them before the root sees it, and losing one host loses nothing.

Keep these settings (they are the defaults):

```
MONGODB_WRITE_CONCERN=majority
MONGODB_WRITE_JOURNAL=true
```

With `1` or `0`, or with the journal off, the root can certify leaves that exist on one disk only, or not yet on any disk.

**One member means one copy.** The test networks run one member (`deploy/testnet`, the `mongo` service, data in `<generation>/mongo`). Losing that disk ends the shard. This is accepted for the test networks only, because they can be started again.

**Two members give a second copy but no availability.** When either one stops, the other cannot form a majority, the aggregator cannot write and it exits.

## Going from one member to three

The commands use `mongo1`, `mongo2` and `mongo3` for the addresses of the three members. Each name must reach its member from the other members and from the aggregator. Start every member with the same `--replSet rs0`, listening on an address the others can reach (`--bind_ip`).

The members need a private network between them. Across hosts, also turn on MongoDB authentication (a shared key file and a database user). The single-member setup in `deploy/testnet` has none and relies on an isolated network. Authentication is not covered here.

Add the new, empty members one at a time on the primary. Wait until each is `SECONDARY` before going on. The aggregator can keep running.

```
mongosh "mongodb://mongo1:27017/?directConnection=true"
rs.conf().members.map(m => m.host)     // the existing member must be listed under a name the others can reach
rs.add({host: "mongo2:27017"})
rs.status().members.map(m => m.name + " " + m.stateStr)
rs.add({host: "mongo3:27017"})
rs.status().members.map(m => m.name + " " + m.stateStr)
```

If the existing member is listed as `localhost` or by another name the new members cannot reach, fix that first:

```
const c = rs.conf()
c.members[0].host = "mongo1:27017"
rs.reconfig(c)
```

Then list all three in the aggregator's connection string and restart it:

```
MONGODB_URI=mongodb://mongo1:27017,mongo2:27017,mongo3:27017/?replicaSet=rs0
```

## Backup

A backup is valid for a restore only if **no leaf has been certified since it was taken**. So a backup is good for moving a stopped shard or for keeping the data of a shard that will not run again. It does not protect a running shard against disk loss. Only more members do that.

Stop the aggregator first, then dump the whole database, and keep the aggregator stopped for as long as you want the backup to stay valid:

```
mongodump --uri "mongodb://mongo1:27017,mongo2:27017,mongo3:27017/?replicaSet=rs0" --db aggregator --archive=aggregator.archive.gz --gzip
```

A dump taken while the aggregator runs is out of date as soon as the next leaf is certified.

For a generation of `deploy/testnet`, `backup.py` stops the generation and archives it, including the `mongo` directory. The same rule applies to that archive.

## Restore

Keep the aggregator stopped. Restore into the replica set, replacing the database:

```
mongosh "mongodb://mongo1:27017,mongo2:27017,mongo3:27017/?replicaSet=rs0" --eval 'db.getSiblingDB("aggregator").dropDatabase({w: "majority"})'
mongorestore --uri "mongodb://mongo1:27017,mongo2:27017,mongo3:27017/?replicaSet=rs0" --writeConcern majority --archive=aggregator.archive.gz --gzip
```

Drop only when you are sure the archive is the newest data you have. If the current database may hold newer leaves, copy its files aside first.

Start the aggregator. If it keeps running and certifies, the backup held every leaf. If it exits with the message below, it did not.

A backup can also differ from the certified state only by rounds that added no leaves, for example when the shard kept running idle after the dump. The root hash is then the same. Aggregator versions with [ristik/aggregator-go#50](https://github.com/ristik/aggregator-go/pull/50) continue from such a backup and log `Local state has the certified root at an earlier round`. Earlier versions refuse it with the message below.

## Losing one of three members

Nothing is lost. The other two elect a primary.

1. Look at the aggregator. If the lost member was the primary, the aggregator may have exited while the new one was being elected. Start it again. Run it under a supervisor that restarts it (`deploy/testnet` uses `restart: unless-stopped`).
2. Replace the member. On the current primary, remove the old entry, start an **empty** member and add it:

```
rs.status().members.map(m => m.name + " " + m.stateStr)
rs.remove("mongo1:27017")
rs.add({host: "mongo1:27017"})
```

3. Wait until it is `SECONDARY`. Until then you have no spare.

## Losing two of three, or the first of two

The remaining member cannot elect itself, and the aggregator stops. Forcing the member list makes it primary again.

The remaining member may not have the newest writes: with three members, a majority write needs only two. The aggregator checks this for you and refuses to run if a certified leaf is missing. If you can recover a disk of one of the lost members, keep it.

1. Stop the aggregator.
2. Make sure the lost members are really stopped and cannot come back. A member that is only cut off from the network must be shut down first.
3. If more than one member survives anywhere, keep the one with the newest data (`rs.status()`, `optimeDate`).
4. Save a copy of the surviving member's data:

```
mongodump --uri "mongodb://mongo1:27017/?directConnection=true" --db aggregator --archive=survivor.archive.gz --gzip
```

5. On the surviving member:

```
mongosh "mongodb://mongo1:27017/?directConnection=true"
const c = rs.conf()
c.members = c.members.filter(m => m.host === "mongo1:27017")     // the survivor
rs.reconfig(c, {force: true})
db.hello().isWritablePrimary                                     // wait for true
```

6. While the survivor is alone, point the aggregator at it: `MONGODB_URI=mongodb://mongo1:27017/?replicaSet=rs0`. Start it and check that it keeps running and certifies.
7. Add two **empty** members as above. Never add an old member back with its old data.

## The error message

```
local committed state does not match latest certified root: local block 19 root 0cdc33a4..., latest UC block 56 root baeae813...
```

The aggregator then exits, and does so again after every restart. "Local" is the database, "UC block" is what the root chain has certified.

- **The two roots differ.** The database does not hold the certified leaves. It is an old backup, a member that lagged behind, or a wrong database (check `MONGODB_URI` and `MONGODB_DATABASE`). Stop the aggregator and find the newest copy: another member, its disk, or a backup taken after the last certified leaf. Restore that. If no copy has every leaf, the shard cannot continue.
- **The two roots are the same** and only the block numbers differ, with the local one lower. No leaf is missing. Use an aggregator version with [ristik/aggregator-go#50](https://github.com/ristik/aggregator-go/pull/50).

## What was tested

On one host, with three `mongo:7.0` members on separate ports and data volumes, one root and one aggregator: going from one member to three, dump and restore with the aggregator stopped, losing the primary of three, replacing it, losing two of three with the forced reconfig, and refusing a backup that lacked certified leaves. The member rename and the dump from a lone survivor were tried with two members. Separate hosts and authentication were not tested.
