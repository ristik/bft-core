// Independent bounded transition search. Build with c++ -O3 -std=c++17.
// Input: limit in bond units, first and last size. See committee_search.md.
#include <algorithm>
#include <array>
#include <cassert>
#include <iostream>
#include <map>
#include <random>
#include <set>
#include <sstream>
#include <tuple>
#include <vector>
using namespace std;
using Count = long long;
enum { OK, POOR, SILENT, UNKNOWN, EXIT=4, KEY=8, X=12 };
struct Seat {
    int w, state;
    bool excluded() const { return state>=X; }
    bool poor() const { return state%4==POOR || silent(); }
    bool silent() const { return state%4==SILENT; }
    bool risk() const { return state%4!=OK; }
    bool operator==(const Seat& b) const {return w==b.w && state==b.state;}
    bool operator<(const Seat& b) const {return tie(w,state)<tie(b.w,b.state);}
};
using R = vector<Seat>;
int W(const R& r){int w=0; for(auto s:r)w+=s.w; return w;}
int F(int w){return (w-1)/3;}
int ceiling(const R& r){
    int c=4;
    for(;c>0;--c){
        int sum=0; for(auto s:r)sum+=min(c,s.w);
        if(4*c<=sum)return c;
    }
    return 0;
}
string name(const R& r){
    ostringstream s;
    for(auto a:r)s<<a.w<<"-"<<a.state<<" ";
    return s.str();
}
struct Stats{
    Count starts=0, clear=0, waiting=0, blocked=0, unsafe=0, edges=0;
};
Stats stat[2][5];
int group=0;
Count sizes[2][17]={}, exclusions[2]={};
int limit, pool;
map<string, Count> failed;
map<string, R> shortest;
void record(string label, const R& r){
    ++failed[label];
    auto& a=shortest[label];
    if(a.empty() || make_tuple(r.size(),W(r),r)<make_tuple(a.size(),W(a),a))a=r;
}
struct Election {
    const R& old;
    int w, f, mu=5, risk=0, silent=0, bars=0, excludedWeight=0;
    bool repair;
    Election(const R& r):old(r),w(W(r)),f(F(w)){
        for(auto s:r){
            mu=min(mu,s.w); risk+=s.risk()*s.w; silent+=s.silent()*s.w;
            bars+=s.excluded(); excludedWeight+=s.excluded()*s.w;
        }
        repair=f-silent<mu;
    }
    // A one-change trial from O. We also try each permitted carried
    // reduction. For progress it suffices to find a sequence of such trials.
    bool legal(R& next,int out,int bid,bool key,int awarded) const {
        int n=old.size(), m=next.size(), d=out!=n, a=bid!=0;
        if(m<4 || m>16 || (repair && (!d || !old[out].silent())))return false;
        int cap=ceiling(next), v=0;
        for(auto& s:next){s.w=min(s.w,cap);v+=s.w;}
        int g=F(v), incoming=a?next.back().w:0, gone=d?old[out].w:0;
        if(3*incoming>=v || 3*gone>=w)return false;
        int distance=gone*v+incoming*w, uncertain=incoming, charged=incoming, silence=0, least=v;
        if(a && bid==awarded)least=incoming;
        for(int i=0,k=0;i<n;++i){
            if(i==out)continue;
            Seat s=old[i]; int y=next[k++].w;
            assert(s.state==next[k-1].state);
            if(s.excluded() && y>s.w)return false;
            least=min(least,y);
            distance+=abs(s.w*v-y*w);
            uncertain+=y*s.risk();
            charged+=y*(s.risk()||s.excluded());
            silence+=y*s.silent();
        }
        if(a && charged>g)return false;
        if(repair){
            if(3*distance>=2*w*v || w*(g-silence)<=v*(f-silent)
                    || w*(g-uncertain)<v*(f-silent))return false;
        }else{
            if(2*distance>w*v)return false;
            if(uncertain>max(least,g-least) &&
                !(d && a && !key && old[out].poor() && (old[out].excluded() || risk>=f)
                  && uncertain<=g && w*(g-uncertain)>=v*(f-risk)))return false;
        }

        // Exact return restores every original authority and weight. A
        // new proposal may not use this reverse edge. The reverse counts,
        // overlap and distance exchange sides; shrink reference remains O.
        assert(3*(v-incoming)>2*v && 3*(w-gone)>2*w);
        // Knapsack over all remaining stable identities, including rebindings.
        // This search assumes persistent duties and a completed wait.
        bool lost = d && !key && (old[out].excluded() || old[out].silent()
            || (old[out].state/4 == EXIT/4 && !old[out].poor()));
        if(g<f){
            int budget=max(0, f-(lost ? gone : 0)), dp[65]={};
            assert(budget>=0);
            for(int i=0,k=0;i<n;++i){
                int y=min(old[i].w, i==out?(key?incoming:0):next[k++].w);

                for(int j=budget;j>=old[i].w;--j)dp[j]=max(dp[j],dp[j-old[i].w]+y);
            }
            if(dp[budget]>g){
                ++stat[group][pool].unsafe;
                return false;
            }
        }
        ++stat[group][pool].edges;
        return true;
    }
};
enum {NONE, LIGHT, HEAVY, FULL, MIXED};
// Fresh healthy applicants after each successful handover for FULL and MIXED.
// With no, or just one, applicant, distinguish exhaustion from permanent failure.
bool path(const R& r,int supply);
bool explore(const R& r,int supply){
    Election e(r);
    if(!e.bars)return true;
    int n=r.size();
    auto trial=[&](int out,int bid,bool key){
        if(!bid && out!=n && n==4)return false;
        if(bid && out==n && n==16)return false;
        R keep;keep.reserve(n+1);
        for(int i=0;i<n;++i)if(i!=out)keep.push_back(r[i]);
        if(bid)keep.push_back({bid,0});
        for(int award=bid;award>=(bid?1:0);--award){
            if(bid)keep.back().w=award;
            auto reductions=[&](auto&& self,int start,bool changed)->bool{
                if(out!=n || bid || changed){
                    R next=keep;
                    if(e.legal(next,out,bid,key,award)){
                        sort(next.begin(),next.end());
                        if(path(next,bid && !key && (supply==LIGHT||supply==HEAVY)?NONE:supply))return true;
                    }
                }
                for(int j=start;j<(int)keep.size();++j)if(keep[j].excluded() && keep[j].w>1){
                    int saved=keep[j].w;
                    for(--keep[j].w;keep[j].w>=1;--keep[j].w)
                        if(self(self,j+1,true))return true;
                    keep[j].w=saved;
                }
                return false;
            };
            if(reductions(reductions,0,false))return true;
        }
        return false;
    };
    auto add=[&](int out){
        if(supply==NONE)return false;
        if(supply!=LIGHT && trial(out,limit,false))return true;
        return (supply==LIGHT || supply==MIXED) && trial(out,1,false);
    };
    for(int pass=0;pass<5;++pass){
        for(int i=n-1;i>=0;--i){
            auto s=r[i];
            if(i+1<n && s==r[i+1])continue;
            if(e.repair && !s.silent())continue;
            if(pass==4){
                if(!e.repair && s.state/4==KEY/4 && trial(i,s.w,true))return true;
                continue;
            }
            int priority=s.excluded()?0:s.silent()?1:s.poor()?2:s.state/4==EXIT/4?3:5;
            if(priority==pass && (add(i) || trial(i,0,false)))return true;
        }
    }
    return !e.repair && (add(n) || trial(n,0,false));
}
// Only failed subproblems need memoization. Successful paths are short.
bool path(const R& r,int supply){
    static set<pair<R,int>> dead;
    auto key=make_pair(r,supply);
    if(dead.count(key))return false;
    if(explore(r,supply))return true;
    dead.insert(move(key));
    return false;
}
Count distributions,withX;
void inspect(const R& r){
    ++distributions;
    group=any_of(r.begin(),r.end(),[](Seat a){return a.state%4==UNKNOWN;});
    ++sizes[group][r.size()];
    bool has=false;
    for(auto s:r)has|=s.excluded();
    withX+=has;exclusions[group]+=has;
    bool done[5]={};
    for(pool=4;pool>=0;--pool){
        auto& z=stat[group][pool];++z.starts;
        if(!has)continue;
        done[pool]=path(r,pool);
        if(done[pool])++z.clear;
        else if(done[MIXED])++z.waiting;
        else ++z.blocked;
    }
    if(has && (!done[MIXED] || !done[FULL])){
        string label=string(group?"unmeasured-":"measured-")+
            (!done[MIXED]?"blocked-":"full-only-")+to_string(r.size());
        record(label,r);
        cout<<"case "<<label<<" "<<name(r)<<"\n";
    }

}
void enumerate(R& r,int start,int remaining){
    if(start==(int)r.size() || remaining<r[start].w){inspect(r);return;}
    // Sort equal-weight classes. Claiming an exit overrides a pending binding.
    // Proof dominates both. Each class independently has the four duty states.
    int first=start && r[start-1].w==r[start].w?r[start-1].state:0;
    // Fill each weight group from its high labels towards zero.
    int upper=start && r[start-1].w==r[start].w?first:15;
    for(int i=0;i<=upper;++i){
        r[start].state=i;
        enumerate(r,start+1,remaining-(i?r[start].w:0));
    }
    r[start].state=0;
}
int main(int argc,char** argv){
    assert(argc==4);
    limit=atoi(argv[1]);int lo=atoi(argv[2]),hi=atoi(argv[3]);
    mt19937 gen(231100+limit);
    for(int n=lo;n<=hi;++n){
        if(limit==2){
            for(int h=0;h<=n;++h){
                if(h && n+h<8)continue;
                R r(n,{1,0});for(int i=0;i<h;++i)r[n-i-1].w=2;
                enumerate(r,0,F(n+h));
            }
        }else{
            for(int j=0;j<10000;++j){
                R r(n); for(auto& s:r)s={1+int(gen()%limit),0};
                int c=ceiling(r);for(auto& s:r)s.w=min(s.w,c);
                int free=F(W(r));
                for(auto& s:r)if(s.w<=free && gen()%3){
                    s.state=1+gen()%15;
                    if(j%2==0 && s.state%4==UNKNOWN)--s.state;
                    free-=s.w;
                }
                sort(r.begin(),r.end());inspect(r);
            }
        }
        cerr<<"finished "<<n<<" states "<<distributions<<" with exclusion "<<withX<<endl;
    }
    cout<<"total "<<distributions<<" with exclusion "<<withX<<"\n";
    for(int j=0;j<=1;++j){
        Count total=0; for(auto v:sizes[j])total+=v;
        cout<<"group "<<j<<" states "<<total<<" with bars "<<exclusions[j]<<"\n";
        for(int i=0;i<5;++i){
        auto z=stat[j][i];cout<<"pool "<<i<<" clear "<<z.clear<<" wait "<<z.waiting<<" blocked "<<z.blocked<<" rejectedShare "<<z.unsafe<<" edges "<<z.edges<<"\n";
    }
    }
    for(auto [key,count]:failed)cout<<key<<" "<<count<<" "<<name(shortest[key])<<"\n";
}
