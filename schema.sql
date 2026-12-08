create table profiles(id uuid primary key references auth.users on delete cascade, full_name text, email text,
 role text not null default 'user', blocked boolean not null default false,
 ref_code text unique not null default substr(md5(gen_random_uuid()::text),1,8), referred_by uuid references profiles);
create table tasks(id bigint generated always as identity primary key, title text not null, description text not null,
 category text not null, reward numeric(10,2) not null check(reward>0), minutes int not null, active boolean not null default true);
create table submissions(id bigint generated always as identity primary key, task_id bigint not null references tasks,
 user_id uuid not null references profiles, proof text not null, reward numeric(10,2) not null,
 status text not null default 'pending', created_at timestamptz default now(), unique(task_id,user_id));
create table transactions(id bigint generated always as identity primary key, user_id uuid not null references profiles,
 amount numeric(10,2) not null, type text not null, created_at timestamptz default now());
create unique index one_daily on transactions(user_id,((created_at at time zone 'Asia/Tashkent')::date)) where type='daily';
create table withdrawals(id bigint generated always as identity primary key, user_id uuid not null references profiles,
 amount numeric(10,2) not null, method text not null, account text not null,
 status text not null default 'pending', payment_ref text, created_at timestamptz default now());

create function is_admin() returns boolean language sql stable security definer set search_path=public as
$$select exists(select 1 from profiles where id=auth.uid() and role='admin' and not blocked)$$;
create function active_user() returns void language plpgsql security definer set search_path=public as
$$begin if not exists(select 1 from profiles where id=auth.uid() and not blocked) then raise exception 'Ruxsat yo''q'; end if; end$$;

create function new_user() returns trigger language plpgsql security definer set search_path=public as
$$begin insert into profiles(id,email,full_name,referred_by) values(new.id,new.email,new.raw_user_meta_data->>'name',
 (select id from profiles where ref_code=new.raw_user_meta_data->>'ref')); return new; end$$;
create trigger on_signup after insert on auth.users for each row execute function new_user();

create function submit_task(p_task bigint,p_proof text) returns void language plpgsql security definer set search_path=public as
$$declare r numeric; begin perform active_user();
 select reward into r from tasks where id=p_task and active;
 if r is null or length(trim(p_proof))<10 then raise exception 'Topshiriq yopiq yoki javob juda qisqa'; end if;
 insert into submissions(task_id,user_id,proof,reward) values(p_task,auth.uid(),p_proof,r)
 on conflict(task_id,user_id) do update set proof=excluded.proof,reward=excluded.reward,status='pending',created_at=now()
 where submissions.status='rejected';
 if not found then raise exception 'Bu topshiriq allaqachon yuborilgan'; end if; end$$;

create function review_submission(p_id bigint,p_ok boolean) returns void language plpgsql security definer set search_path=public as
$$declare s submissions; ref uuid; begin
 if not is_admin() then raise exception 'Faqat admin'; end if;
 update submissions set status=case when p_ok then 'approved' else 'rejected' end where id=p_id and status='pending' returning * into s;
 if s.id is null or not p_ok then return; end if;
 insert into transactions(user_id,amount,type) values(s.user_id,s.reward,'task');
 select referred_by into ref from profiles where id=s.user_id;
 if ref is not null and (select count(*) from submissions where user_id=s.user_id and status='approved')=1 then
  insert into transactions(user_id,amount,type) values(ref,0.50,'referral'); end if; end$$;

create function claim_daily() returns void language plpgsql security definer set search_path=public as
$$begin perform active_user(); insert into transactions(user_id,amount,type) values(auth.uid(),0.05,'daily');
exception when unique_violation then raise exception 'Bugungi bonus olingan'; end$$;

create function request_withdrawal(p_amount numeric,p_method text,p_account text) returns void language plpgsql security definer set search_path=public as
$$begin perform active_user(); perform 1 from profiles where id=auth.uid() for update;
 if p_amount is null or p_amount<5 or p_method not in('PayPal','Bank','Uzcard/Humo') or length(trim(p_account))<5 then raise exception 'Minimal summa $5, rekvizitni tekshiring'; end if;
 if p_amount>(select coalesce(sum(amount),0) from transactions where user_id=auth.uid()) then raise exception 'Balans yetarli emas'; end if;
 insert into withdrawals(user_id,amount,method,account) values(auth.uid(),p_amount,p_method,p_account);
 insert into transactions(user_id,amount,type) values(auth.uid(),-p_amount,'withdraw'); end$$;

create function review_withdrawal(p_id bigint,p_paid boolean,p_ref text) returns void language plpgsql security definer set search_path=public as
$$declare w withdrawals; begin
 if not is_admin() then raise exception 'Faqat admin'; end if;
 if p_paid and coalesce(trim(p_ref),'')='' then raise exception 'To''lov ID kerak'; end if;
 update withdrawals set status=case when p_paid then 'completed' else 'rejected' end,payment_ref=p_ref where id=p_id and status='pending' returning * into w;
 if w.id is not null and not p_paid then insert into transactions(user_id,amount,type) values(w.user_id,w.amount,'refund'); end if; end$$;

create function set_blocked(p_user uuid,p_blocked boolean) returns void language plpgsql security definer set search_path=public as
$$begin if not is_admin() then raise exception 'Faqat admin'; end if; update profiles set blocked=p_blocked where id=p_user; end$$;

create function leaderboard() returns table(name text,total numeric) language sql security definer set search_path=public as
$$select coalesce(p.full_name,'Foydalanuvchi'),sum(t.amount) from transactions t join profiles p on p.id=t.user_id
 where t.type in('task','daily','referral') and not p.blocked group by p.id order by 2 desc limit 10$$;

alter table profiles enable row level security; alter table tasks enable row level security;
alter table submissions enable row level security; alter table transactions enable row level security;
alter table withdrawals enable row level security;
create policy a on profiles for select using(id=auth.uid() or is_admin());
create policy a on tasks for select to authenticated using(active or is_admin() or exists(select 1 from submissions s where s.task_id=tasks.id and s.user_id=auth.uid()));
create policy b on tasks for insert with check(is_admin());
create policy c on tasks for update using(is_admin());
create policy a on submissions for select using(user_id=auth.uid() or is_admin());
create policy a on transactions for select using(user_id=auth.uid() or is_admin());
create policy a on withdrawals for select using(user_id=auth.uid() or is_admin());
revoke execute on all functions in schema public from public, anon;
grant execute on all functions in schema public to authenticated;

-- Admin tayinlash: update profiles set role='admin' where email='SIZNING@EMAIL';

-- API ruxsatlari: qaysi qator ko'rinishini RLS hal qiladi
grant select on profiles, tasks, submissions, transactions, withdrawals to authenticated;
grant insert, update on tasks to authenticated;
