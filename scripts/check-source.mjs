import fs from 'node:fs'
import path from 'node:path'
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {execFileSync} from 'node:child_process'
import {fileURLToPath} from 'node:url'

const root=fileURLToPath(new URL('../',import.meta.url))
const hash=bytes=>createHash('sha256').update(bytes).digest('hex')
const git=args=>execFileSync('git',args,{cwd:root,encoding:'utf8',maxBuffer:32*1024*1024}).trim()
assert.equal(process.env.GOWORK,'off','qualification requires GOWORK=off')
assert.ok((process.env.GOFLAGS??'').split(/\s+/).every(flag=>!flag||flag==='-mod=readonly'),'source qualification rejects Go flag substitution')
const projection='.github/solovey-sources.json'
const transitionFile='provenance/module-path-transition.json'
const persistenceFile='provenance/persistence-migration.json'
const executionFile='provenance/helper-execution-migration.json'
const {version,references,registryProjectionSHA256}=JSON.parse(fs.readFileSync(path.join(root,projection)))
assert.equal(version,1)
assert.equal(hash(JSON.stringify({version,references})),registryProjectionSHA256)
const identity=references['component-server-protection.module'],host=references['host.module']
assert.match(identity,/^github\.com\/[A-Za-z0-9-]+\/solovey-component-server-protection$/)
assert.match(host,/^github\.com\/[A-Za-z0-9-]+\/solovey-host$/)
const platform=references['platform.module'], runtime=references['runtime.module']
assert.match(platform,/^github\.com\/[A-Za-z0-9-]+\/solovey-platform$/)
assert.match(runtime,/^github\.com\/[A-Za-z0-9-]+\/solovey-runtime$/)
const mod=JSON.parse(execFileSync('go',['mod','edit','-json'],{cwd:root,encoding:'utf8'}))
assert.equal(mod.Module.Path,identity)
assert.ok(!(mod.Replace??[]).length,'source module replacements are forbidden')
assert.deepEqual(Object.fromEntries((mod.Require??[]).filter(item=>!item.Indirect).map(item=>[item.Path,item.Version])),{
 [host]:'v0.12.13',[platform]:'v0.3.3',[runtime]:'v0.3.4',
 'github.com/mattn/go-sqlite3':'v1.14.49','golang.org/x/sys':'v0.49.0','gorm.io/driver/sqlite':'v1.6.0','gorm.io/gorm':'v1.31.1'
},'unreviewed direct module requirements')
const source=JSON.parse(fs.readFileSync(path.join(root,'SOURCE_PROVENANCE.json')))
assert.equal(source.schema,'solovey.component.source-provenance/v1')
assert.equal(source.component,'server-protection')
assert.equal(source.originalCommit,'1b6c5818c5bb0f03c879ec5580f967a5aa188396')
assert.equal(hash(fs.readFileSync(path.join(root,'LICENSE'))),source.licenseSHA256,'original license changed')
git(['merge-base','--is-ancestor',source.filteredHistoryCommit,'HEAD'])
const base='2a7938f2220ee494cebc3cb7bc0dd5b74b740d96'
const baselineBlob=name=>execFileSync('git',['show',`${base}:${name}`],{cwd:root})
git(['merge-base','--is-ancestor',base,'HEAD'])
assert.deepEqual(fs.readFileSync(path.join(root,'SOURCE_PROVENANCE.json')),baselineBlob('SOURCE_PROVENANCE.json'),'extraction evidence changed')
const sourceURL=new URL(source.originalRepository)
assert.equal(sourceURL.origin,'https://github.com')
const legacy=/^\/([A-Za-z0-9-]+)\/solovey-ui$/.exec(sourceURL.pathname)?.[1]
assert.ok(legacy,'missing the original source authority')
const knownModules=new Set([identity,host])
const reviewed=JSON.parse(fs.readFileSync(path.join(root,transitionFile)))
assert.deepEqual(Object.keys(reviewed).sort(),['authoredFiles','version'])
assert.equal(reviewed.version,1)
assert.deepEqual(Object.keys(reviewed.authoredFiles).sort(),['.github/workflows/source.yml','README.md','architecture/source_test.go','go.mod','go.sum','scripts/check-frontend.mjs','scripts/check-source.mjs'])
const checked=new Set(['SOURCE_PROVENANCE.json',projection,transitionFile,persistenceFile,executionFile])
function verify(name,expected){
 assert.ok(name&&!name.includes('..')&&!path.isAbsolute(name))
 const bytes=fs.readFileSync(path.join(root,name))
 if(Object.hasOwn(reviewed.authoredFiles,name)){
  assert.equal(hash(baselineBlob(name)),expected,`historical source drift: ${name}`)
  assert.equal(hash(bytes),reviewed.authoredFiles[name],`reviewed namespace change drift: ${name}`)
 }else{
  let original=bytes
  const restore=module=>knownModules.has(module)?`github.com/${legacy}/${module.split('/')[2]}`:module
  if(name.endsWith('.go')){
   const text=bytes.toString('utf8')
   for(const module of knownModules)assert.ok(!text.includes(restore(module)),`old module path: ${name}`)
   const imports=/(^[ \t]*(?:import[ \t]+)?(?:[.\w]+[ \t]+)?")(github\.com\/[A-Za-z0-9-]+\/solovey-[a-z0-9-]+)(?=\/|")/gm
   original=text.replace(imports,(_match,lead,module)=>lead+restore(module))
   if(name==='architecture/source_test.go')original=original.replace(/github\.com\/[A-Za-z0-9-]+\/solovey-[a-z0-9-]+(?=\/|")/g,restore)
   if(name==='service/fronting/planner_architecture_test.go')original=original.replace(/github\.com\/[A-Za-z0-9-]+\/solovey-component-server-protection(?=\/service\/(?:helper|operations|artifacts|repository)")/g,restore)
  }else if(name==='README.md'){
   original=bytes.toString('utf8').replace(/(?<=^The Go module is `)github\.com\/[A-Za-z0-9-]+\/solovey-[a-z0-9-]+(?=`)/m,restore)
  }
  assert.equal(hash(original),expected,`source drift: ${name}`)
 }
 assert.ok(!checked.has(name),`duplicate source mapping: ${name}`)
 checked.add(name)
}
for(const item of source.files)verify(item.destination,item.destinationSHA256)
for(const [name,expected] of Object.entries(source.authoredFiles))verify(name,expected)
const persistence=JSON.parse(fs.readFileSync(path.join(root,persistenceFile)))
assert.deepEqual(Object.keys(persistence).sort(),['adapted','history','panelIntegration','relocation','version'])
assert.equal(persistence.version,1)
assert.equal(persistence.history,'038dce12563a0301eae906a2e4a9cd15b6984dec')
assert.equal(persistence.relocation,'32256985a15a2ce656080cb8ab61be17bb79caa6')
assert.deepEqual(persistence.panelIntegration,["service/repository/restore_lifetime_test.go"])
git(['merge-base','--is-ancestor',persistence.history,persistence.relocation])
git(['merge-base','--is-ancestor',persistence.relocation,'HEAD'])
const moved=git(['ls-tree','-r','--name-only',persistence.relocation,'--','service/artifacts','service/backendstore','service/repository']).split('\n')
assert.equal(moved.length,61)
for (const name of moved) {
 const original='components/server-protection/'+name.replace(/^service\/backendstore\//,'backendstore/')
 assert.equal(git(['rev-parse',persistence.relocation+':'+name]),git(['rev-parse',persistence.history+':'+original]),'historical relocation drift: '+name)
 if(persistence.panelIntegration.includes(name)){
  assert.ok(!fs.existsSync(path.join(root,name)),'Panel integration test present at the component boundary')
  continue
 }
 const bytes=fs.readFileSync(path.join(root,name))
 const old=execFileSync('git',['show',persistence.relocation+':'+name],{cwd:root})
 const adapted=persistence.adapted[name]
 assert.equal(hash(bytes),adapted??hash(old),'persistence source drift: '+name)
 assert.ok(!checked.has(name),'duplicate source mapping: '+name)
 checked.add(name)
}
for(const name of Object.keys(persistence.adapted))assert.ok(moved.includes(name)&&!persistence.panelIntegration.includes(name),'unreviewed persistence adaptation: '+name)
const execution=JSON.parse(fs.readFileSync(path.join(root,executionFile)))
assert.deepEqual(Object.keys(execution).sort(),['adapted','authored','history','panelBase','relocation','version'])
assert.equal(execution.version,1)
assert.equal(execution.panelBase,'532a23d842d06ddd93753bbe0cff6758d902da0d')
assert.equal(execution.history,'fadc8f29d17b1b56242d900a7c247e1fb88b0c3a')
assert.equal(execution.relocation,'5379248b1ef12afb0c6c536bc4d13927ede5e09d')
git(['merge-base','--is-ancestor',execution.history,execution.relocation])
git(['merge-base','--is-ancestor',execution.relocation,'HEAD'])
const helperFiles=git(['ls-tree','-r','--name-only',execution.relocation,'--','binding/helper']).split('\n')
assert.equal(helperFiles.length,14)
for (const name of helperFiles) {
 const original=name.replace(/^binding\/helper\//,'components/server-protection/service/helper/')
 assert.equal(git(['rev-parse',execution.relocation+':'+name]),git(['rev-parse',execution.history+':'+original]),'helper relocation drift: '+name)
 const old=execFileSync('git',['show',execution.relocation+':'+name],{cwd:root})
 assert.equal(hash(fs.readFileSync(path.join(root,name))),execution.adapted[name]??hash(old),'helper source drift: '+name)
 assert.ok(!checked.has(name),'duplicate source mapping: '+name)
 checked.add(name)
}
for (const name of Object.keys(execution.adapted)) assert.ok(helperFiles.includes(name),'unreviewed helper adaptation: '+name)
assert.deepEqual(Object.keys(execution.authored),['binding/helper/root_test.go'])
for (const [name,expected] of Object.entries(execution.authored)) {
 assert.equal(hash(fs.readFileSync(path.join(root,name))),expected,'helper fixture drift: '+name)
 checked.add(name)
}
const tracked=git(['ls-files','-z']).split('\0').filter(Boolean)
assert.deepEqual([...checked].sort(),[...tracked].sort(),'every tracked file needs a reviewed source identity')
assert.ok(!tracked.some(name=>name.includes('node_modules/')||name.startsWith('.frontend-check/')||name.startsWith('components/')),'generated or retired Product source included')
const output=execFileSync('go',['list','-deps','-test','-json','./...'],{cwd:root,encoding:'utf8',maxBuffer:24*1024*1024})
const packages=(output.match(/^{[\s\S]*?^}/gm)??[]).map(JSON.parse)
assert.ok(packages.length>0)
const allowed=new Set([
 identity,host,platform,runtime,'golang.org/x/sys','golang.org/x/text',
 'github.com/jinzhu/inflection','github.com/jinzhu/now','github.com/mattn/go-sqlite3','gorm.io/driver/sqlite','gorm.io/gorm',
 'github.com/mdlayher/netlink','github.com/mdlayher/socket','golang.org/x/net','golang.org/x/sync'
])
for(const pkg of packages)if(pkg.Module){assert.ok(allowed.has(pkg.Module.Path),`unapproved dependency ${pkg.ImportPath}`);assert.ok(!pkg.Module.Replace,'source module substitution')}
for(const name of tracked.filter(name=>/\.(go|ts|vue)$/.test(name))) {
 const text=fs.readFileSync(path.join(root,name),'utf8')
 assert.ok(!/github\.com\/[^/]+\/solovey-ui\//i.test(text),`private Product dependency: ${name}`)
 assert.ok(!/from\s+['"]@\//.test(text),`private UI import: ${name}`)
 assert.ok(!/\b(?:M[026][A-C]?|R7|Wave|Phase|Goal)[-_]\w+/.test(text),`development-stage identifier: ${name}`)
}
const descriptor=JSON.parse(fs.readFileSync(path.join(root,'component.json')))
assert.equal(descriptor.id,'server-protection')
assert.equal(descriptor.delivery,'in-process')
assert.equal(descriptor.defaultEnabled,false)
assert.equal(descriptor.version,'2')
assert.equal(descriptor.database.migrationVersion,'2')
assert.equal(descriptor.database.tables.length,30)
assert.deepEqual(descriptor.database.compatibilityRange,{minimumSchema:'1',maximumSchema:'1'})
assert.equal(hash(fs.readFileSync(path.join(root,'component.json'))),source.manifestSHA256)
// Review the complete retained history and current source; report object IDs only.
const objects=git(['rev-list','--objects','HEAD']).split('\n').filter(Boolean).map(line=>line.split(' ')[0])
const batch=execFileSync('git',['cat-file','--batch'],{cwd:root,input:objects.join('\n')+'\n',maxBuffer:128*1024*1024})
const rules=[/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/,/\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255})\b/,/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/,/\bxox[baprs]-[A-Za-z0-9-]{24,}\b/]
const findings=[];let offset=0,blobs=0
while(offset<batch.length){
 const end=batch.indexOf(10,offset);assert.ok(end>offset)
 const [oid,type,sizeText]=batch.subarray(offset,end).toString().split(' '),size=Number(sizeText)
 assert.ok(Number.isSafeInteger(size)&&size>=0)
 const bytes=batch.subarray(end+1,end+1+size);offset=end+size+2
 if(type==='blob'||type==='commit'){if(type==='blob')blobs++;const text=bytes.toString();if(rules.some(rule=>rule.test(text)))findings.push({object:oid,type})}
}
assert.deepEqual(findings,[],'potential secret in retained source history')
for(const name of tracked){const text=fs.readFileSync(path.join(root,name),'utf8');assert.ok(!rules.some(rule=>rule.test(text)),`potential secret in current source: ${name}`)}
console.log(JSON.stringify({status:'PASS',packages:packages.length,allowedModules:[...allowed],mappedSources:source.files.length,trackedFiles:tracked.length,privateProductImports:0,historyBlobsReviewed:blobs,secretFindings:0,filteredHistoryPreserved:true}))
